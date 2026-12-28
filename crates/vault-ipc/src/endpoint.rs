use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use interprocess::local_socket::{
    GenericFilePath, GenericNamespaced, Listener, ListenerNonblockingMode, ListenerOptions, Name,
    NameType as _, Stream, ToFsName as _, ToNsName as _, prelude::*,
};

use crate::error::{IpcError, IpcResult};
use crate::protocol::{IpcRequest, IpcResponse, read_frame, write_frame};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointKind {
    Collector,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectOutcome {
    /// Primary instance collected all batched paths from itself and secondary callers.
    Collected(Vec<PathBuf>),
    /// Secondary instance forwarded its paths to an already-running collector and should exit.
    ForwardedToExisting,
}

pub fn endpoint_name(kind: EndpointKind) -> String {
    let raw_user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_owned());
    let user: String = raw_user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let user = if user.is_empty() { "default" } else { &user };
    let role = match kind {
        EndpointKind::Collector => "collector",
        EndpointKind::Agent => "agent",
    };
    format!("vaultforge-{role}-{user}")
}

pub fn send_request(endpoint: &str, req: &IpcRequest) -> IpcResult<IpcResponse> {
    let name = to_socket_name(endpoint)?;
    let mut stream = Stream::connect(name)?;
    write_frame(&mut stream, req)?;
    read_frame(&mut stream)
}

pub struct IpcServer {
    listener: Listener,
}

impl IpcServer {
    pub fn bind(endpoint: &str) -> IpcResult<Self> {
        let name = to_socket_name(endpoint)?;
        let listener = ListenerOptions::new()
            .name(name)
            .nonblocking(ListenerNonblockingMode::Accept)
            .create_sync()?;
        Ok(Self { listener })
    }

    pub fn try_accept(&self) -> IpcResult<Option<Stream>> {
        match self.listener.accept() {
            Ok(stream) => Ok(Some(stream)),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(IpcError::Io(err)),
        }
    }

    pub fn handle_connection<F>(mut stream: Stream, handler: F) -> IpcResult<()>
    where
        F: FnOnce(IpcRequest) -> IpcResponse,
    {
        let req = read_frame(&mut stream)?;
        let resp = handler(req);
        write_frame(&mut stream, &resp)
    }
}

pub fn collect_multi_select(
    endpoint: &str,
    initial_paths: Vec<PathBuf>,
    debounce: Duration,
) -> IpcResult<CollectOutcome> {
    collect_multi_select_with_ready(endpoint, initial_paths, debounce, None)
}

fn collect_multi_select_with_ready(
    endpoint: &str,
    initial_paths: Vec<PathBuf>,
    debounce: Duration,
    on_bound: Option<std::sync::mpsc::Sender<()>>,
) -> IpcResult<CollectOutcome> {
    let listener = match IpcServer::bind(endpoint) {
        Ok(server) => {
            if let Some(tx) = on_bound {
                let _ = tx.send(());
            }
            server
        }
        Err(IpcError::Io(err))
            if matches!(
                err.kind(),
                ErrorKind::AddrInUse | ErrorKind::PermissionDenied
            ) =>
        {
            let req = IpcRequest::EnqueuePaths {
                paths: initial_paths.clone(),
            };
            match send_request(endpoint, &req) {
                Ok(_) => return Ok(CollectOutcome::ForwardedToExisting),
                // Avoid dropping paths if the previous primary exited between bind and connect.
                Err(IpcError::Io(conn_err))
                    if matches!(
                        conn_err.kind(),
                        ErrorKind::NotFound | ErrorKind::ConnectionRefused
                    ) =>
                {
                    return Ok(CollectOutcome::Collected(dedup_paths(initial_paths)));
                }
                Err(other) => return Err(other),
            }
        }
        Err(err) => return Err(err),
    };

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut collected: Vec<PathBuf> = Vec::new();
    push_unique(&mut seen, &mut collected, initial_paths);

    let mut deadline = Instant::now() + debounce;
    while Instant::now() < deadline {
        match listener.try_accept()? {
            Some(stream) => {
                let mut incoming = Vec::new();
                let _ = IpcServer::handle_connection(stream, |req| match req {
                    IpcRequest::EnqueuePaths { paths } => {
                        incoming = paths;
                        IpcResponse::Ok
                    }
                    _ => IpcResponse::Error {
                        message: "unexpected collector command".to_owned(),
                    },
                });
                if !incoming.is_empty() {
                    push_unique(&mut seen, &mut collected, incoming);
                    deadline = Instant::now() + debounce;
                }
            }
            None => thread::sleep(POLL_INTERVAL),
        }
    }

    Ok(CollectOutcome::Collected(collected))
}

fn to_socket_name(endpoint: &str) -> IpcResult<Name<'static>> {
    if endpoint.is_empty()
        || !endpoint
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(IpcError::InvalidName(endpoint.to_owned()));
    }
    let sock = format!("{endpoint}.sock");
    if GenericNamespaced::is_supported() {
        Ok(sock.to_ns_name::<GenericNamespaced>()?)
    } else {
        let path = std::env::temp_dir().join(sock);
        Ok(path.to_fs_name::<GenericFilePath>()?)
    }
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    push_unique(&mut seen, &mut out, paths);
    out
}

fn push_unique(seen: &mut HashSet<PathBuf>, out: &mut Vec<PathBuf>, paths: Vec<PathBuf>) {
    for path in paths {
        if seen.insert(path.clone()) {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_endpoint(tag: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("vf-ipc-test-{tag}-{}-{nanos}", std::process::id())
    }

    #[test]
    fn endpoint_name_is_sanitized() {
        let name = endpoint_name(EndpointKind::Agent);
        assert!(name.starts_with("vaultforge-agent-"));
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn server_client_ping_round_trip() -> IpcResult<()> {
        let ep = unique_endpoint("ping");
        let server = IpcServer::bind(&ep)?;

        let ep_client = ep.clone();
        let handle = thread::spawn(move || send_request(&ep_client, &IpcRequest::AgentPing));

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(conn) = server.try_accept()? {
                break conn;
            }
            if Instant::now() >= deadline {
                return Err(IpcError::InvalidName(
                    "timed out waiting for client".to_owned(),
                ));
            }
            thread::sleep(POLL_INTERVAL);
        };

        IpcServer::handle_connection(stream, |req| match req {
            IpcRequest::AgentPing => IpcResponse::Pong {
                version: "0.1.0".to_owned(),
            },
            _ => IpcResponse::Error {
                message: "unexpected".to_owned(),
            },
        })?;

        let resp = handle
            .join()
            .map_err(|_| IpcError::InvalidName("client thread panicked".to_owned()))??;
        assert_eq!(
            resp,
            IpcResponse::Pong {
                version: "0.1.0".to_owned()
            }
        );
        Ok(())
    }

    #[test]
    fn collector_merges_and_deduplicates_multi_select() -> IpcResult<()> {
        let ep = unique_endpoint("collect");
        let ep_secondary = ep.clone();

        let (tx, rx) = std::sync::mpsc::channel();
        let primary = thread::spawn(move || {
            collect_multi_select_with_ready(
                &ep,
                vec![PathBuf::from("one.txt"), PathBuf::from("two.txt")],
                Duration::from_millis(250),
                Some(tx),
            )
        });

        rx.recv()
            .map_err(|_| IpcError::InvalidName("primary collector failed to bind".to_owned()))?;
        let secondary = collect_multi_select(
            &ep_secondary,
            vec![PathBuf::from("two.txt"), PathBuf::from("three.txt")],
            Duration::from_millis(100),
        )?;
        assert_eq!(secondary, CollectOutcome::ForwardedToExisting);

        let result = primary
            .join()
            .map_err(|_| IpcError::InvalidName("collector thread panicked".to_owned()))??;
        assert_eq!(
            result,
            CollectOutcome::Collected(vec![
                PathBuf::from("one.txt"),
                PathBuf::from("two.txt"),
                PathBuf::from("three.txt"),
            ])
        );
        Ok(())
    }
}
