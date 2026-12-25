use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("IPC frame exceeds maximum allowed size")]
    FrameTooLarge,

    #[error("invalid IPC endpoint name: {0}")]
    InvalidName(String),
}

pub type IpcResult<T> = Result<T, IpcError>;
