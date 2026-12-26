pub mod archive;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod format;
mod header_ops;
pub mod inplace_full;
pub mod sealed;

pub use engine::{
    LockOptions, LockResult, UnlockResult, UnlockSecret, inspect_vault, is_vault_file, lock_bundle,
    lock_path, unlock_vault,
};
pub use error::{VaultError, VaultResult};
pub use format::{ItemKind, KdfParams, LockMode, PublicHeader, SecretMetadata};
pub use sealed::{
    ProgressTracker, SEALED_STORAGE_DIR, SealedLockOutput, is_drive_root, is_os_drive,
    is_sealed_stub, lock_drive_root, lock_sealed_path, peek_sealed_storage_dir, unlock_sealed_path,
};
