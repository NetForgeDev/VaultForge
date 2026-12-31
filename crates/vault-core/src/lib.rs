pub mod archive;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod format;
mod header_ops;
pub mod inplace_full;
mod progress;
mod quick_v2;
pub mod resume;
pub mod sealed;
pub mod shield;
mod stream;
mod unlock_resume;

pub use engine::{
    LockOptions, LockResult, UnlockResult, UnlockSecret, inspect_vault, is_vault_file, lock_bundle,
    lock_bundle_with_progress, lock_path, peek_vault_hint, resolve_vault_target, unlock_vault,
    unlock_vault_with_progress,
};
pub use error::{RedactedSecret, VaultError, VaultResult};
pub use format::{ItemKind, KdfParams, LockMode, PublicHeader, SecretMetadata};
pub use header_ops::{measure_path_bytes, temp_sibling_path, unique_numbered_path, unix_now_secs};
pub use progress::ProgressTracker;
pub use resume::{
    RESUME_EXTENSION, ResumeSummary, inspect_resume, peek_resume_hint, resume_lock_file,
    resume_sibling_path, rollback_resumed_lock,
};
pub use sealed::{
    SEALED_STORAGE_DIR, SealedLockOutput, UnlockedStub, is_drive_root, is_os_drive, is_sealed_stub,
    lock_drive_root, lock_sealed_path, open_sealed_stub, peek_sealed_storage_dir,
    unlock_opened_sealed_stub, unlock_sealed_path,
};
pub use shield::{
    folder_meta_path, is_locked_folder, is_shield_footer, lock_drive_in_place,
    lock_folder_in_place, lock_shield_file_in_place, peek_in_place_drive_subdirs,
    unlock_drive_in_place, unlock_folder_in_place, unlock_opened_drive_in_place,
    unlock_opened_folder_in_place, unlock_shield_file_in_place,
};
pub use unlock_resume::{UNLOCK_RESUME_EXTENSION, unlock_resume_sibling_path};
