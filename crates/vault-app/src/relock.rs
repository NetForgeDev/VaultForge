use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use vault_core::LockMode;
use vault_db::{HideMode, ItemState, VaultStore};
use vault_platform::{delete_relock_spec, load_relock_spec, store_relock_spec};
use zeroize::Zeroizing;

use crate::app_state::{LockJob, execute_lock_job};
use crate::presets::{ItemLockPreset, PublicPresets, presets_dir_from_db};

pub const RELOCK_QUEUE_FILE: &str = "relock-queue.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub id: String,
    pub timeout_secs: u64,
}

/// Ephemeral relock recipe stored strictly inside the OS keyring (never plaintext on disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelockSpec {
    pub id: String,
    pub restored_path: PathBuf,
    pub vault_path: PathBuf,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub quick_header_bytes: u64,
    pub password: String,
    pub timeout_secs: u64,
    #[serde(default)]
    pub delete_protected: bool,
}

pub fn relock_queue_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(RELOCK_QUEUE_FILE)
}

pub fn load_queue(db_path: &Path) -> Vec<QueueEntry> {
    let Ok(bytes) = fs::read(relock_queue_path(db_path)) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_queue(db_path: &Path, entries: &[QueueEntry]) {
    let path = relock_queue_path(db_path);
    if entries.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_vec(entries) {
        let _ = fs::write(path, json);
    }
}

pub fn schedule_relock(db_path: &Path, spec: &RelockSpec) {
    if spec.timeout_secs == 0 {
        cancel_relock(db_path, &spec.id);
        return;
    }
    let Ok(json) = serde_json::to_string(spec) else {
        return;
    };
    let zero_json = Zeroizing::new(json);
    if store_relock_spec(&spec.id, zero_json.as_str()).is_err() {
        return;
    }

    let mut entries = load_queue(db_path);
    upsert_entry(
        &mut entries,
        QueueEntry {
            id: spec.id.clone(),
            timeout_secs: spec.timeout_secs,
        },
    );
    save_queue(db_path, &entries);
    notify_agent_state(true);
}

pub fn cancel_relock(db_path: &Path, record_id: &str) {
    let _ = delete_relock_spec(record_id);
    let mut entries = load_queue(db_path);
    let before = entries.len();
    entries.retain(|e| e.id != record_id);
    if entries.len() != before {
        save_queue(db_path, &entries);
    }
}

pub fn clear_all_relocks(db_path: &Path) {
    for entry in load_queue(db_path) {
        let _ = delete_relock_spec(&entry.id);
    }
    save_queue(db_path, &[]);
}

/// Ensures the headless agent is running when items await auto-lock; when the queue is empty
/// the agent exits automatically within 2 seconds without needing IPC shutdown messages.
pub fn notify_agent_state(needs_running: bool) {
    if needs_running && let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).arg("--agent").spawn();
    }
}

pub fn perform_auto_relock(record_id: &str) -> Result<(), String> {
    let platform = vault_platform::current_platform();
    let paths = platform.app_paths().map_err(|e| e.to_string())?;
    let Some(raw) = load_relock_spec(record_id).map_err(|e| e.to_string())? else {
        cancel_relock(&paths.db_path, record_id);
        return Err("missing relock spec in OS keyring (removed stale queue entry)".to_owned());
    };
    let spec: RelockSpec = match serde_json::from_str(raw.as_str()) {
        Ok(s) => s,
        Err(err) => {
            cancel_relock(&paths.db_path, record_id);
            return Err(format!("invalid relock spec JSON: {err}"));
        }
    };
    if !spec.restored_path.exists() {
        cancel_relock(&paths.db_path, record_id);
        return Err(format!(
            "unlocked path no longer exists: {}",
            spec.restored_path.display()
        ));
    }

    let job = LockJob {
        paths: vec![spec.restored_path.clone()],
        skipped_already_locked: 0,
        secret: Zeroizing::new(spec.password.clone()),
        profile_id: None,
        auto_lock_secs: Some(spec.timeout_secs),
        mode: spec.mode,
        create_recovery: spec.create_recovery,
        bundle_multi: false,
        hide_mode: spec.hide_mode,
        obfuscate_name: spec.obfuscate_name,
        quick_header_bytes: spec.quick_header_bytes,
        progress: vault_core::ProgressTracker::new(),
        delete_protected: spec.delete_protected,
    };

    // On failure (e.g. file open in Word/VLC), keep the spec so the agent retries after cooldown.
    let outcome = execute_lock_job(job)?;

    // Persist locked state and presets BEFORE clearing the queue.
    let dir = presets_dir_from_db(&paths.db_path);
    let mut presets = PublicPresets::load(&dir);
    for (rec, _) in &outcome.new_records {
        presets.record_item_preset(
            &rec.original_path,
            &rec.vault_path,
            ItemLockPreset {
                profile_id: rec.profile_id.clone(),
                mode: rec.lock_mode,
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
            },
            &dir,
        );
    }

    if !VaultStore::is_encrypted(&paths.db_path).unwrap_or(true)
        && let Ok(mut store) = VaultStore::open_or_create(&paths.db_path, None)
        && let Some((rec, _)) = outcome.new_records.into_iter().next()
    {
        let _ = store.set_record_state(&spec.id, ItemState::Locked);
        let _ = store.relocate_record(&spec.id, rec.vault_path);
        let _ = store.save();
    }

    cancel_relock(&paths.db_path, record_id);
    Ok(())
}

fn upsert_entry(entries: &mut Vec<QueueEntry>, entry: QueueEntry) {
    if let Some(existing) = entries.iter_mut().find(|e| e.id == entry.id) {
        existing.timeout_secs = entry.timeout_secs;
    } else {
        entries.push(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_upsert_replaces_existing_id() {
        let mut entries = Vec::new();
        upsert_entry(
            &mut entries,
            QueueEntry {
                id: "a".to_owned(),
                timeout_secs: 60,
            },
        );
        upsert_entry(
            &mut entries,
            QueueEntry {
                id: "b".to_owned(),
                timeout_secs: 300,
            },
        );
        upsert_entry(
            &mut entries,
            QueueEntry {
                id: "a".to_owned(),
                timeout_secs: 120,
            },
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].timeout_secs, 120);
    }
}
