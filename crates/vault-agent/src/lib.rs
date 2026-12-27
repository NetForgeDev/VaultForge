pub mod monitor;

use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use monitor::{AgentState, PendingItem};
use vault_db::VaultStore;
use vault_ipc::{
    EndpointKind, IpcError, IpcRequest, IpcResponse, IpcServer, endpoint_name, send_request,
};
use vault_platform::{PlatformAdapter, current_platform};

const IPC_POLL_INTERVAL: Duration = Duration::from_millis(200);
const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const ACTIVITY_RESET_THRESHOLD: Duration = Duration::from_secs(5);
const RELOCK_QUEUE_FILE: &str = "relock-queue.json";

#[derive(serde::Deserialize)]
struct QueueEntry {
    id: String,
    timeout_secs: u64,
}

pub fn run_agent() {
    let platform = current_platform();
    let Ok(paths) = platform.app_paths() else {
        return;
    };

    let endpoint = endpoint_name(EndpointKind::Agent);
    let server = match IpcServer::bind(&endpoint) {
        Ok(server) => server,
        Err(IpcError::Io(err))
            if matches!(
                err.kind(),
                ErrorKind::AddrInUse | ErrorKind::PermissionDenied
            ) =>
        {
            // Ask the existing agent instance to reload state, then exit quietly.
            let _ = send_request(&endpoint, &IpcRequest::AgentReload);
            return;
        }
        Err(_) => return,
    };

    let mut state = AgentState::new(load_pending_items(&paths.db_path));
    if state.is_empty() {
        // Zero-RAM idle policy: exit immediately when nothing awaits auto-lock.
        return;
    }

    run_loop(&server, platform.as_ref(), &paths.db_path, &mut state);
}

fn run_loop(
    server: &IpcServer,
    platform: &dyn PlatformAdapter,
    db_path: &Path,
    state: &mut AgentState,
) {
    let mut last_idle_check = Instant::now();

    loop {
        while let Ok(Some(stream)) = server.try_accept() {
            let mut should_reload = false;
            let mut should_exit = false;
            let _ = IpcServer::handle_connection(stream, |req| match req {
                IpcRequest::AgentPing => IpcResponse::Pong {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                IpcRequest::AgentReload => {
                    should_reload = true;
                    IpcResponse::Ok
                }
                IpcRequest::AgentShutdown => {
                    should_exit = true;
                    IpcResponse::Ok
                }
                IpcRequest::EnqueuePaths { .. } => IpcResponse::Error {
                    message: "agent does not accept collector paths".to_owned(),
                },
            });

            if should_exit {
                return;
            }
            if should_reload {
                state.update_pending(load_pending_items(db_path));
                if state.is_empty() {
                    return;
                }
            }
        }

        if last_idle_check.elapsed() >= IDLE_CHECK_INTERVAL {
            last_idle_check = Instant::now();
            if let Ok(idle) = platform.idle_duration() {
                for record_id in state.collect_due(idle, ACTIVITY_RESET_THRESHOLD) {
                    spawn_relock(&record_id);
                }
            }
        }

        thread::sleep(IPC_POLL_INTERVAL);
    }
}

fn load_pending_items(db_path: &Path) -> Vec<PendingItem> {
    // Prefer the non-sensitive relock queue (IDs + timeouts only, works even when Master Password is on).
    if let Some(dir) = db_path.parent() {
        let queue_path = dir.join(RELOCK_QUEUE_FILE);
        if queue_path.exists()
            && let Ok(bytes) = std::fs::read(&queue_path)
            && let Ok(entries) = serde_json::from_slice::<Vec<QueueEntry>>(&bytes)
        {
            return entries
                .into_iter()
                .filter(|e| e.timeout_secs > 0)
                .map(|e| PendingItem {
                    id: e.id,
                    timeout_secs: e.timeout_secs,
                })
                .collect();
        }
    }

    if VaultStore::is_encrypted(db_path).unwrap_or(true) {
        return Vec::new();
    }
    let Ok(store) = VaultStore::open_or_create(db_path, None) else {
        return Vec::new();
    };
    store
        .pending_auto_lock_items()
        .into_iter()
        .map(|(rec, timeout_secs)| PendingItem {
            id: rec.id.clone(),
            timeout_secs,
        })
        .collect()
}

fn spawn_relock(record_id: &str) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).args(["--auto-relock", record_id]).spawn();
    }
}
