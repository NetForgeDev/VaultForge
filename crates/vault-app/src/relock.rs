use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use vault_core::LockMode;
use vault_db::{HideMode, ItemState, VaultStore};
use vault_platform::{
    delete_recovery_key, delete_relock_spec, load_relock_spec, store_recovery_key,
};
use zeroize::Zeroizing;

use crate::job_types::LockJob;
use crate::jobs::execute_lock_job;
use crate::pending_sync::{
    PendingRecordData, PendingSyncEvent, enqueue_event, load_encrypted_json, queue_dir,
    save_encrypted_json, with_state_lock, zeroizing_string,
};
use crate::presets::{ItemLockPreset, PublicPresets, presets_dir_from_db};

pub const RELOCK_QUEUE_FILE: &str = "relock-queue.json";
const RELOCK_SPECS_ENC_FILE: &str = "relock-specs.enc";
const RELOCK_AAD: &[u8] = b"VF-RELOCK-SPECS-V1";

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
    #[serde(with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    pub timeout_secs: u64,
    #[serde(default)]
    pub delete_protected: bool,
    #[serde(default)]
    pub reuse_recovery_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    /// Preserves the item's own explicit override (`None` = "Use default / profile")
    /// separately from the resolved `timeout_secs` used by the idle agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_auto_lock_secs: Option<u64>,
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

pub fn save_queue(db_path: &Path, entries: &[QueueEntry]) -> Result<(), String> {
    let path = relock_queue_path(db_path);
    if entries.is_empty() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.to_string()),
        };
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_vec(entries).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

fn specs_path(db_path: &Path) -> PathBuf {
    queue_dir(db_path).join(RELOCK_SPECS_ENC_FILE)
}

fn load_all_specs(db_path: &Path) -> HashMap<String, RelockSpec> {
    load_encrypted_json(&specs_path(db_path), RELOCK_AAD).unwrap_or_default()
}

fn save_all_specs(db_path: &Path, specs: &HashMap<String, RelockSpec>) -> Result<(), String> {
    let path = specs_path(db_path);
    if specs.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    save_encrypted_json(&path, RELOCK_AAD, specs)
}

pub fn schedule_relock(db_path: &Path, spec: &RelockSpec) {
    if spec.timeout_secs == 0 {
        cancel_relock(db_path, &spec.id);
        return;
    }
    let saved = with_state_lock(db_path, || {
        let mut specs = load_all_specs(db_path);
        specs.insert(spec.id.clone(), spec.clone());
        if save_all_specs(db_path, &specs).is_err() {
            return false;
        }

        let mut entries = load_queue(db_path);
        upsert_entry(
            &mut entries,
            QueueEntry {
                id: spec.id.clone(),
                timeout_secs: spec.timeout_secs,
            },
        );
        save_queue(db_path, &entries).is_ok()
    })
    .unwrap_or(false);
    if saved {
        notify_agent_state(true);
    }
}

/// Stores an encrypted relock recipe for `Lock on Close` / `Lock All Now` without adding an idle timer.
pub fn save_manual_relock(db_path: &Path, spec: &RelockSpec) {
    let _ = with_state_lock(db_path, || {
        let mut specs = load_all_specs(db_path);
        specs.insert(spec.id.clone(), spec.clone());
        let _ = save_all_specs(db_path, &specs);
    });
}

pub fn pending_relock_count(db_path: &Path) -> usize {
    load_all_specs(db_path).len()
}

/// Returns active idle-queued record IDs mapped to their effective timeout in seconds.
pub fn queue_timeout_map(db_path: &Path) -> HashMap<String, u64> {
    load_queue(db_path)
        .into_iter()
        .filter(|e| e.timeout_secs > 0)
        .map(|e| (e.id, e.timeout_secs))
        .collect()
}

/// Removes an item from the idle auto-lock queue while keeping its manual relock recipe intact
/// (so `Lock All Now` / `Lock on Close` still work for this unlocked session).
pub fn remove_from_queue_only(db_path: &Path, record_id: &str) -> Result<(), String> {
    with_state_lock(db_path, || -> Result<(), String> {
        let mut specs = load_all_specs(db_path);
        if let Some(spec) = specs.get_mut(record_id) {
            spec.timeout_secs = 0;
            save_all_specs(db_path, &specs)?;
        }
        let mut entries = load_queue(db_path);
        let before = entries.len();
        entries.retain(|e| e.id != record_id);
        if entries.len() != before {
            save_queue(db_path, &entries)?;
        }
        Ok(())
    })?
}

/// Updates an active `RelockSpec` in place if present and syncs `relock-queue.json`.
pub fn update_spec_if_present<F: FnOnce(&mut RelockSpec)>(
    db_path: &Path,
    record_id: &str,
    f: F,
) -> Result<(), String> {
    let needs_agent = with_state_lock(db_path, || -> Result<bool, String> {
        let mut specs = load_all_specs(db_path);
        let Some(spec) = specs.get_mut(record_id) else {
            return Ok(false);
        };
        f(spec);
        let timeout = spec.timeout_secs;
        save_all_specs(db_path, &specs)?;

        let mut entries = load_queue(db_path);
        if timeout > 0 {
            upsert_entry(
                &mut entries,
                QueueEntry {
                    id: record_id.to_owned(),
                    timeout_secs: timeout,
                },
            );
            save_queue(db_path, &entries)?;
            Ok(true)
        } else {
            let before = entries.len();
            entries.retain(|e| e.id != record_id);
            if entries.len() != before {
                save_queue(db_path, &entries)?;
            }
            Ok(false)
        }
    })??;
    if needs_agent {
        notify_agent_state(true);
    }
    Ok(())
}

pub fn cancel_relock(db_path: &Path, record_id: &str) {
    let _ = delete_relock_spec(record_id);
    let _ = with_state_lock(db_path, || {
        let mut specs = load_all_specs(db_path);
        if specs.remove(record_id).is_some() {
            let _ = save_all_specs(db_path, &specs);
        }
        let mut entries = load_queue(db_path);
        let before = entries.len();
        entries.retain(|e| e.id != record_id);
        if entries.len() != before {
            let _ = save_queue(db_path, &entries);
        }
    });
}

pub fn clear_all_relocks(db_path: &Path) {
    let _ = with_state_lock(db_path, || {
        for entry in load_queue(db_path) {
            let _ = delete_relock_spec(&entry.id);
        }
        let _ = fs::remove_file(specs_path(db_path));
        let _ = save_queue(db_path, &[]);
    });
}

/// Ensures the headless agent is running when items await auto-lock; when the queue is empty
/// the agent exits automatically within 2 seconds without needing IPC shutdown messages.
pub fn notify_agent_state(needs_running: bool) {
    if needs_running && let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).arg("--agent").spawn();
    }
}

pub fn relock_all_pending(db_path: &Path) -> usize {
    let ids: Vec<String> = load_all_specs(db_path).into_keys().collect();
    let mut locked = 0usize;
    for id in ids {
        if perform_auto_relock(&id).is_ok() {
            locked += 1;
        }
    }
    locked
}

pub fn perform_auto_relock(record_id: &str) -> Result<(), String> {
    let platform = vault_platform::current_platform();
    let paths = platform.app_paths().map_err(|e| e.to_string())?;
    let spec = if let Some(s) = load_all_specs(&paths.db_path).remove(record_id) {
        s
    } else if let Some(raw) = load_relock_spec(record_id).map_err(|e| e.to_string())? {
        // Backwards compatibility for relock specs queued by <= 1.7.0.
        match serde_json::from_str::<RelockSpec>(raw.as_str()) {
            Ok(s) => s,
            Err(err) => {
                cancel_relock(&paths.db_path, record_id);
                return Err(format!("invalid legacy relock spec JSON: {err}"));
            }
        }
    } else {
        cancel_relock(&paths.db_path, record_id);
        return Err("missing relock spec (removed stale queue entry)".to_owned());
    };
    if !spec.restored_path.exists() {
        cancel_relock(&paths.db_path, record_id);
        return Err(format!(
            "unlocked path no longer exists: {}",
            spec.restored_path.display()
        ));
    }
    if vault_core::resolve_vault_target(&spec.restored_path).is_some() {
        // Already manually re-locked (e.g. in-place folder/drive); drop the stale auto-lock entry.
        cancel_relock(&paths.db_path, record_id);
        return Ok(());
    }

    let mut existing_recovery_keys = HashMap::new();
    if spec.create_recovery
        && spec.reuse_recovery_key
        && let Ok(Some(rk)) = vault_platform::load_recovery_key(&spec.id)
    {
        existing_recovery_keys.insert(spec.restored_path.clone(), rk);
    }
    let job = LockJob {
        paths: vec![spec.restored_path.clone()],
        skipped_already_locked: 0,
        secret: spec.password.clone(),
        profile_id: spec.profile_id.clone(),
        auto_lock_secs: spec.item_auto_lock_secs,
        mode: spec.mode,
        create_recovery: spec.create_recovery,
        bundle_multi: false,
        hide_mode: spec.hide_mode,
        obfuscate_name: spec.obfuscate_name,
        quick_header_bytes: spec.quick_header_bytes,
        progress: vault_core::ProgressTracker::new(),
        delete_protected: spec.delete_protected,
        clear_recent_on_lock: PublicPresets::load(&presets_dir_from_db(&paths.db_path))
            .settings
            .clear_recent_on_lock,
        reuse_recovery_key: spec.reuse_recovery_key,
        existing_recovery_keys,
        last_shown_rk_hashes: HashMap::new(),
        password_hint: spec.password_hint.clone(),
    };

    // On failure (e.g. file open in Word/VLC), keep the spec so the agent retries after cooldown.
    let outcome = execute_lock_job(job)?;

    // Persist locked state, presets, and fresh Recovery Key BEFORE clearing the queue.
    let dir = presets_dir_from_db(&paths.db_path);
    let mut presets = PublicPresets::load(&dir);
    for (rec, _) in &outcome.new_records {
        // Preserve the last key hash the user actually saw in the UI so rotated background keys are shown next time.
        let last_shown_rk_hash = presets
            .find_for_path(&rec.original_path)
            .and_then(|p| p.last_shown_rk_hash.clone());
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
                reuse_recovery_key: rec.reuse_recovery_key,
                record_id: Some(spec.id.clone()),
                last_shown_rk_hash,
                password_hint: rec.password_hint.clone(),
            },
            &dir,
        );
        presets.mark_locked(&rec.original_path, &rec.vault_path, &dir);
    }

    if let Some((rec, new_rk)) = outcome.new_records.into_iter().next() {
        if !VaultStore::is_encrypted(&paths.db_path).unwrap_or(true) {
            let saved_id = with_state_lock(&paths.db_path, || {
                let Ok(mut store) = VaultStore::open_or_create(&paths.db_path, None) else {
                    return None;
                };
                let target_id = store
                    .records()
                    .iter()
                    .find(|r| r.id == spec.id || r.original_path == rec.original_path)
                    .map(|r| r.id.clone());
                let saved_id = match target_id {
                    Some(id) => {
                        let _ = store.set_record_state(&id, ItemState::Locked);
                        let _ = store.relocate_record(&id, rec.vault_path);
                        Some(id)
                    }
                    None => store.upsert_record(rec).ok(),
                };
                let _ = store.save();
                saved_id
            })
            .ok()
            .flatten();
            if let Some(id) = saved_id {
                match new_rk {
                    Some(key) => {
                        let _ = store_recovery_key(&id, key.as_str());
                    }
                    None => {
                        let _ = delete_recovery_key(&id);
                    }
                }
            }
        } else {
            // Queue the relocked record & its fresh Recovery Key for Dashboard unlock sync.
            let data = PendingRecordData::from_new_record(&rec, new_rk.as_ref());
            enqueue_event(&paths.db_path, &PendingSyncEvent::Locked(data));
        }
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

    #[test]
    fn legacy_relock_spec_defaults_item_auto_lock_to_none() -> Result<(), serde_json::Error> {
        let legacy = r#"{
            "id": "r1",
            "restored_path": "a.txt",
            "vault_path": "a.vfg",
            "mode": "FullStream",
            "hide_mode": "None",
            "obfuscate_name": false,
            "create_recovery": true,
            "quick_header_bytes": 4194304,
            "password": "pw",
            "timeout_secs": 900
        }"#;
        let parsed: RelockSpec = serde_json::from_str(legacy)?;
        assert_eq!(parsed.timeout_secs, 900);
        assert_eq!(parsed.item_auto_lock_secs, None);
        Ok(())
    }
}
