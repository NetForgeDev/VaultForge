use std::path::PathBuf;
use std::sync::Arc;

use vault_core::{ItemKind, LockMode, ProgressTracker};
use vault_db::{HideMode, NewRecord};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnlockActionMode {
    #[default]
    Unlock,
    Resume,
    Rollback,
}

pub struct LockRequest<'a> {
    pub typed_password: &'a str,
    pub profile_index: usize,
    pub mode: LockMode,
    pub create_recovery: bool,
    pub bundle_multi: bool,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub auto_lock_secs: Option<u64>,
    pub delete_protected: bool,
    pub reuse_recovery_key: bool,
    pub password_hint: Option<&'a str>,
}

pub struct LockJob {
    pub paths: Vec<PathBuf>,
    pub skipped_already_locked: usize,
    pub secret: Zeroizing<String>,
    pub profile_id: Option<String>,
    pub auto_lock_secs: Option<u64>,
    pub mode: LockMode,
    pub create_recovery: bool,
    pub bundle_multi: bool,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub quick_header_bytes: u64,
    pub delete_protected: bool,
    pub progress: Arc<ProgressTracker>,
    pub clear_recent_on_lock: bool,
    pub reuse_recovery_key: bool,
    pub existing_recovery_keys: std::collections::HashMap<PathBuf, Zeroizing<String>>,
    pub last_shown_rk_hashes: std::collections::HashMap<PathBuf, String>,
    pub password_hint: Option<String>,
}

pub struct LockJobOutcome {
    pub message: String,
    pub recovery_key: Option<Zeroizing<String>>,
    pub recovery_key_changed: bool,
    pub new_records: Vec<(NewRecord, Option<Zeroizing<String>>)>,
    pub first_vault_path: Option<PathBuf>,
    pub is_paused: bool,
    pub failed_notes: Vec<String>,
}

pub struct UnlockJob {
    pub vault_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub progress: Arc<ProgressTracker>,
    pub auto_lock_secs: Option<u64>,
    pub preserve_item_auto_lock: bool,
    pub delete_protected: bool,
}

pub struct UnlockBatchJob {
    pub items: Vec<(PathBuf, bool)>,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub progress: Arc<ProgressTracker>,
    /// `None` preserves each unlocked item's own saved `auto_lock_secs`;
    /// `Some(override_val)` applies that choice to all items unlocked in this batch.
    pub auto_lock_secs: Option<Option<u64>>,
}

pub struct UnlockBatchOutcome {
    pub unlocked: Vec<UnlockJobOutcome>,
    pub auth_failed: Vec<PathBuf>,
    pub other_errors: Vec<String>,
}

pub struct UnlockJobOutcome {
    pub message: String,
    pub vault_path: PathBuf,
    pub restored_path: PathBuf,
    pub auto_lock_secs: Option<u64>,
    pub preserve_item_auto_lock: bool,
    pub relock_password: Option<Zeroizing<String>>,
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
}

pub struct ResumeJob {
    pub source_path: PathBuf,
    pub resume_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub hide_mode: HideMode,
    pub delete_protected: bool,
    pub progress: Arc<ProgressTracker>,
    pub profile_id: Option<String>,
    pub auto_lock_secs: Option<u64>,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub reuse_recovery_key: bool,
    pub password_hint: Option<String>,
}

pub struct RollbackJob {
    pub record_id: String,
    pub source_path: PathBuf,
    pub resume_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub delete_protected: bool,
}

pub struct SettingsUpdate<'a> {
    pub auto_lock: bool,
    pub timeout_text: &'a str,
    pub default_lock_mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_names: bool,
    pub quick_header_mb_text: &'a str,
    pub check_updates: bool,
    pub auto_close: bool,
    pub delete_protection: bool,
    pub create_recovery: bool,
    pub clear_recent_on_lock: bool,
    pub lock_on_close: bool,
    pub theme_index: u8,
    pub default_reuse_recovery_key: bool,
    pub include_prereleases: bool,
}

pub struct LastLockDefaults {
    pub profile_index: Option<usize>,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub auto_lock_secs: Option<u64>,
    pub delete_protected: bool,
    pub reuse_recovery_key: bool,
    pub password_hint: Option<String>,
}

pub struct ItemSettingsUpdate<'a> {
    pub id: &'a str,
    pub profile_index: usize,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub reuse_recovery_key: bool,
    pub delete_protected: bool,
    pub auto_lock_secs: Option<u64>,
    pub password_hint: Option<&'a str>,
}
