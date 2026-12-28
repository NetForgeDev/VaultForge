pub mod monitor;

use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monitor::{AgentState, PendingItem};
use vault_ipc::{EndpointKind, IpcServer, endpoint_name};
use vault_platform::current_platform;

const CHECK_INTERVAL: Duration = Duration::from_secs(2);
const RETRY_COOLDOWN: Duration = Duration::from_secs(30);
const RELOCK_QUEUE_FILE: &str = "relock-queue.json";

#[derive(serde::Deserialize)]
struct QueueEntry {
    id: String,
    timeout_secs: u64,
}

/// Runs the single-instance headless Auto-Lock loop, invoking `relock_fn` directly in-process.
/// Exits automatically the moment `relock-queue.json` becomes empty (0 MB RAM when idle).
pub fn run_agent_with<F>(relock_fn: F)
where
    F: Fn(&str) -> Result<(), String>,
{
    let platform = current_platform();
    let Ok(paths) = platform.app_paths() else {
        return;
    };

    // Bind only as a single-instance lock; if another agent is already alive, it polls the queue itself.
    let endpoint = endpoint_name(EndpointKind::Agent);
    let _single_instance_lock = match IpcServer::bind(&endpoint) {
        Ok(server) => server,
        Err(_) => {
            #[cfg(target_os = "macos")]
            {
                // Remove a stale Unix socket file left behind after a crash or SIGKILL.
                let sock = std::env::temp_dir().join(format!("{endpoint}.sock"));
                if sock.exists()
                    && vault_ipc::send_request(&endpoint, &vault_ipc::IpcRequest::AgentPing)
                        .is_err()
                {
                    let _ = std::fs::remove_file(&sock);
                }
                let Ok(server) = IpcServer::bind(&endpoint) else {
                    return;
                };
                server
            }
            #[cfg(not(target_os = "macos"))]
            return;
        }
    };

    let mut state = AgentState::new(load_pending_items(&paths.db_path));
    if state.is_empty() {
        return;
    }

    let log_path = paths.config_dir.join("agent.log");
    loop {
        if let Ok(idle) = platform.idle_duration() {
            for record_id in state.collect_due(idle, Instant::now(), RETRY_COOLDOWN) {
                match relock_fn(&record_id) {
                    Ok(()) => append_log(
                        &log_path,
                        &format!("auto-relocked {record_id} (idle={}s)", idle.as_secs()),
                    ),
                    Err(err) => {
                        append_log(&log_path, &format!("relock failed for {record_id}: {err}"))
                    }
                }
            }
        }

        thread::sleep(CHECK_INTERVAL);
        state.update_pending(load_pending_items(&paths.db_path));
        if state.is_empty() {
            return;
        }
    }
}

fn load_pending_items(db_path: &Path) -> Vec<PendingItem> {
    let Some(dir) = db_path.parent() else {
        return Vec::new();
    };
    let Ok(bytes) = std::fs::read(dir.join(RELOCK_QUEUE_FILE)) else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_slice::<Vec<QueueEntry>>(&bytes) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|e| e.timeout_secs > 0)
        .map(|e| PendingItem {
            id: e.id,
            timeout_secs: e.timeout_secs,
        })
        .collect()
}

fn append_log(path: &Path, message: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Keep the diagnostic log bounded so it never grows indefinitely.
    let truncate = std::fs::metadata(path).is_ok_and(|m| m.len() > 64 * 1024);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    if let Ok(mut file) = opts.open(path) {
        let _ = writeln!(file, "[{ts}] {message}");
    }
}
