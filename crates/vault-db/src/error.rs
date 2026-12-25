use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault core error: {0}")]
    Core(#[from] vault_core::VaultError),

    #[error("database serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("invalid database header or corrupted file")]
    InvalidFormat,

    #[error("unsupported database version: {0}")]
    UnsupportedVersion(u16),

    #[error("master password is required to open this database")]
    MasterPasswordRequired,

    #[error("wrong master password or tampered database")]
    AuthenticationFailed,

    #[error("saving cached profile secrets requires a master password")]
    MasterPasswordRequiredForSecrets,

    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    #[error("profile name already exists: {0}")]
    DuplicateProfileName(String),

    #[error("record not found: {0}")]
    RecordNotFound(String),
}

pub type DbResult<T> = Result<T, DbError>;
