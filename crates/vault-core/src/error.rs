use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

/// Wrapper whose `Debug` impl redacts secret material so recovery keys never leak into logs.
#[derive(Clone)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid vault header or unsupported file format")]
    InvalidFormat,

    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u16),

    #[error("authentication failed: wrong password, recovery key, or tampered data")]
    AuthenticationFailed,

    #[error("invalid key derivation parameters: {0}")]
    Kdf(String),

    #[error("system random generator failed: {0}")]
    Rng(String),

    #[error("recovery key format is invalid")]
    InvalidRecoveryKey,

    #[error("metadata serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("file is too large for single-stream chunk counter")]
    ChunkCounterOverflow,

    #[error("path error: {0}")]
    InvalidPath(String),

    #[error("operation cancelled by user")]
    Cancelled,

    #[error("operation paused and saved ({completed_chunks}/{total_chunks} chunks)")]
    Paused {
        resume_path: std::path::PathBuf,
        completed_chunks: u32,
        total_chunks: u32,
        recovery_key: Option<RedactedSecret>,
    },

    #[error("not enough free disk space (need {needed} bytes, available {available} bytes)")]
    InsufficientSpace { needed: u64, available: u64 },
}

pub type VaultResult<T> = Result<T, VaultError>;
