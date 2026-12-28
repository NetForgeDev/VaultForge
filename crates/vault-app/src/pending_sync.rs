use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vault_core::crypto::random_bytes;
use vault_core::{ItemKind, LockMode};
use vault_db::{HideMode, NewRecord};
use vault_platform::{delete_pending_sync, load_pending_sync, store_pending_sync};
use zeroize::Zeroizing;

const PENDING_INDEX_FILE: &str = "pending-sync.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecordData {
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
    pub original_path: PathBuf,
    pub vault_path: PathBuf,
    pub profile_id: Option<String>,
    pub auto_lock_secs: Option<u64>,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub recovery_key: Option<String>,
    #[serde(default)]
    pub delete_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_path: Option<PathBuf>,
}

impl PendingRecordData {
    pub fn from_new_record(rec: &NewRecord, recovery_key: Option<&Zeroizing<String>>) -> Self {
        Self {
            display_name: rec.display_name.clone(),
            item_kind: rec.item_kind,
            lock_mode: rec.lock_mode,
            original_path: rec.original_path.clone(),
            vault_path: rec.vault_path.clone(),
            profile_id: rec.profile_id.clone(),
            auto_lock_secs: rec.auto_lock_secs,
            hide_mode: rec.hide_mode,
            obfuscate_name: rec.obfuscate_name,
            create_recovery: rec.create_recovery,
            recovery_key: recovery_key.map(|k| k.to_string()),
            delete_protected: rec.delete_protected,
            resume_path: rec.resume_path.clone(),
        }
    }

    pub fn into_parts(self) -> (NewRecord, Option<Zeroizing<String>>) {
        let rec = NewRecord {
            display_name: self.display_name,
            item_kind: self.item_kind,
            lock_mode: self.lock_mode,
            original_path: self.original_path,
            vault_path: self.vault_path,
            profile_id: self.profile_id,
            auto_lock_secs: self.auto_lock_secs,
            hide_mode: self.hide_mode,
            obfuscate_name: self.obfuscate_name,
            create_recovery: self.create_recovery,
            delete_protected: self.delete_protected,
            resume_path: self.resume_path,
        };
        (rec, self.recovery_key.map(Zeroizing::new))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PendingSyncEvent {
    Locked(PendingRecordData),
    Unlocked {
        vault_path: PathBuf,
        restored_path: PathBuf,
        display_name: String,
        item_kind: ItemKind,
        lock_mode: LockMode,
        auto_lock_secs: Option<u64>,
    },
}

/// Persists event payloads strictly inside the OS keyring and keeps only random IDs on disk.
pub fn enqueue_event(db_path: &Path, event: &PendingSyncEvent) {
    let Ok(bytes) = random_bytes::<8>() else {
        return;
    };
    let id = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]
    );
    let Ok(json) = serde_json::to_string(event) else {
        return;
    };
    let zero_json = Zeroizing::new(json);
    if store_pending_sync(&id, zero_json.as_str()).is_err() {
        return;
    }

    let mut ids = load_index(db_path);
    ids.push(id);
    save_index(db_path, &ids);
}

pub fn has_pending_events(db_path: &Path) -> bool {
    index_path(db_path).exists()
}

pub fn drain_events(db_path: &Path) -> Vec<PendingSyncEvent> {
    let ids = load_index(db_path);
    if ids.is_empty() {
        return Vec::new();
    }
    let mut events = Vec::with_capacity(ids.len());
    for id in ids {
        if let Ok(Some(raw)) = load_pending_sync(&id)
            && let Ok(event) = serde_json::from_str::<PendingSyncEvent>(raw.as_str())
        {
            events.push(event);
        }
        let _ = delete_pending_sync(&id);
    }
    save_index(db_path, &[]);
    events
}

fn index_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(PENDING_INDEX_FILE)
}

fn load_index(db_path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(index_path(db_path)) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_index(db_path: &Path, ids: &[String]) {
    let path = index_path(db_path);
    if ids.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_vec(ids) {
        let _ = fs::write(path, json);
    }
}
