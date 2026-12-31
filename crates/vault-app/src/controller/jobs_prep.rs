use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vault_core::{ProgressTracker, is_drive_root, resolve_vault_target, resume_sibling_path};
use vault_db::{HideMode, ItemState, NewRecord, VaultRecord};
use vault_platform::load_profile_secret;
use zeroize::Zeroizing;

use super::{AppController, resolve_effective_timeout, save_store_locked, sync_record_recovery};
use crate::job_types::{
    LastLockDefaults, LockJob, LockJobOutcome, LockRequest, ResumeJob, RollbackJob, UnlockBatchJob,
    UnlockJobOutcome,
};
use crate::pending_sync::{PendingRecordData, PendingSyncEvent, enqueue_event};
use crate::presets::{ItemLockPreset, presets_dir_from_db};
use crate::relock::{RelockSpec, cancel_relock, save_manual_relock, schedule_relock};

struct ResolvedLockSecret {
    secret: Zeroizing<String>,
    profile_id: Option<String>,
}

impl AppController {
    pub fn prepare_lock_job(&self, req: &LockRequest<'_>) -> Result<LockJob, String> {
        if self.pending_lock_paths.is_empty() {
            return Err("No items selected to lock.".to_owned());
        }
        let (unlocked_paths, skipped): (Vec<PathBuf>, Vec<PathBuf>) = self
            .pending_lock_paths
            .iter()
            .cloned()
            .partition(|p| resolve_vault_target(p).is_none());
        if unlocked_paths.is_empty() {
            return Err("Selected item(s) are already locked.".to_owned());
        }
        let ResolvedLockSecret { secret, profile_id } =
            self.resolve_lock_secret(req.typed_password, req.profile_index)?;
        let quick_mb = self.active_settings().quick_header_mb.clamp(1, 64);
        let bundle = req.bundle_multi && !self.has_drive_in_pending_lock();
        let mut existing_recovery_keys = HashMap::new();
        let mut last_shown_rk_hashes = HashMap::new();
        if req.create_recovery && !bundle {
            for p in &unlocked_paths {
                if let Some(hash) = self
                    .presets
                    .find_for_path(p)
                    .and_then(|preset| preset.last_shown_rk_hash.clone())
                {
                    last_shown_rk_hashes.insert(p.clone(), hash);
                }
                if req.reuse_recovery_key
                    && let Some(rk) = self.find_saved_recovery_key_for_source(p)
                {
                    existing_recovery_keys.insert(p.clone(), rk);
                }
            }
        }

        let password_hint = req
            .password_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(h) = &password_hint
            && h.len() > vault_core::format::MAX_HINT_BYTES
        {
            return Err(format!(
                "Password hint is too long (max {} bytes).",
                vault_core::format::MAX_HINT_BYTES
            ));
        }

        Ok(LockJob {
            paths: unlocked_paths,
            skipped_already_locked: skipped.len(),
            secret,
            profile_id,
            auto_lock_secs: req.auto_lock_secs,
            mode: req.mode,
            create_recovery: req.create_recovery,
            bundle_multi: bundle,
            hide_mode: req.hide_mode,
            obfuscate_name: req.obfuscate_name,
            quick_header_bytes: quick_mb * 1024 * 1024,
            delete_protected: req.delete_protected,
            progress: ProgressTracker::new(),
            clear_recent_on_lock: self.active_settings().clear_recent_on_lock,
            reuse_recovery_key: req.reuse_recovery_key,
            existing_recovery_keys,
            last_shown_rk_hashes,
            password_hint,
        })
    }

    pub fn commit_lock_outcome(&mut self, outcome: LockJobOutcome) {
        let dir = presets_dir_from_db(&self.db_path);
        for (rec, recovery_key) in outcome.new_records {
            let orig_path = rec.original_path.clone();
            let vault_path = rec.vault_path.clone();
            let create_rec = rec.create_recovery;
            let paused_rp = rec.resume_path.clone();
            let is_bundle = rec.item_kind == vault_core::ItemKind::Bundle;
            let last_shown_rk_hash = recovery_key
                .as_ref()
                .map(|rk| crate::op_lock::hash_recovery_key(rk.as_str()))
                .or_else(|| {
                    self.presets
                        .find_for_path(&orig_path)
                        .and_then(|p| p.last_shown_rk_hash.clone())
                });
            let mut preset = ItemLockPreset {
                profile_id: rec.profile_id.clone(),
                mode: rec.lock_mode,
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
                reuse_recovery_key: rec.reuse_recovery_key,
                record_id: self
                    .presets
                    .find_for_path(&orig_path)
                    .and_then(|p| p.record_id.clone()),
                last_shown_rk_hash,
                password_hint: rec.password_hint.clone(),
            };
            // Remove only committed paths so a background completion never wipes another open popup.
            if is_bundle {
                self.pending_lock_paths.clear();
            } else {
                self.pending_lock_paths.retain(|p| p != &orig_path);
            }
            if let Some(store) = self.store.as_mut() {
                if let Ok(id) = store.upsert_record(rec) {
                    preset.record_id = Some(id.clone());
                    if let Some(rp) = paused_rp.as_ref() {
                        let _ = store.set_record_paused(&id, rp.clone());
                    } else {
                        cancel_relock(&self.db_path, &id);
                    }
                    sync_record_recovery(&id, create_rec, recovery_key);
                }
            } else {
                if paused_rp.is_none()
                    && let Some(id) = preset.record_id.as_deref()
                {
                    cancel_relock(&self.db_path, id);
                }
                let data = PendingRecordData::from_new_record(&rec, recovery_key.as_ref());
                enqueue_event(&self.db_path, &PendingSyncEvent::Locked(data));
            }
            self.presets
                .record_item_preset(&orig_path, &vault_path, preset, &dir);
            if paused_rp.is_none() {
                self.presets.mark_locked(&orig_path, &vault_path, &dir);
            }
        }
        if let Some(store) = self.store.as_ref() {
            let _ = save_store_locked(&self.db_path, store);
        }
    }

    pub fn prepare_unlock_batch_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
        auto_lock_secs: Option<u64>,
    ) -> Result<UnlockBatchJob, String> {
        let targets = self.unlock_targets();
        if targets.is_empty() {
            return Err("No container selected.".to_owned());
        }
        if secret_text.is_empty() {
            return Err("Password or Recovery Key cannot be empty.".to_owned());
        }
        let items = targets
            .into_iter()
            .map(|vp| {
                let dp = self.is_path_delete_protected(&vp);
                (vp, dp)
            })
            .collect();
        Ok(UnlockBatchJob {
            items,
            secret: Zeroizing::new(secret_text.to_owned()),
            use_recovery,
            progress: ProgressTracker::new(),
            auto_lock_secs,
        })
    }

    pub fn unlock_targets(&self) -> Vec<PathBuf> {
        self.pending_unlock_paths.clone()
    }

    pub fn set_unlock_targets(&mut self, paths: Vec<PathBuf>) {
        self.pending_unlock_paths = paths;
    }

    pub fn skip_first_unlock_target(&mut self) -> Vec<PathBuf> {
        let mut targets = self.unlock_targets();
        if !targets.is_empty() {
            targets.remove(0);
        }
        self.set_unlock_targets(targets.clone());
        targets
    }

    pub fn has_drive_in_pending_lock(&self) -> bool {
        self.pending_lock_paths.iter().any(|p| is_drive_root(p))
    }

    fn is_path_delete_protected(&self, vault_path: &Path) -> bool {
        self.store
            .as_ref()
            .and_then(|s| s.records().iter().find(|r| r.vault_path == vault_path))
            .map(|r| r.delete_protected)
            .or_else(|| {
                self.presets
                    .find_for_path(vault_path)
                    .map(|p| p.delete_protected)
            })
            .unwrap_or(false)
    }

    pub fn commit_unlock_outcome(&mut self, outcome: &UnlockJobOutcome) {
        struct RelockDefaults {
            id: String,
            mode: vault_core::LockMode,
            hide_mode: HideMode,
            obfuscate_name: bool,
            create_recovery: bool,
            delete_protected: bool,
            reuse_recovery_key: bool,
            profile_id: Option<String>,
            password_hint: Option<String>,
        }

        let header_hint = vault_core::peek_vault_hint(&outcome.vault_path)
            .ok()
            .flatten();
        let mut relock_info = None;
        if let Some(store) = self.store.as_mut() {
            let found = store
                .records()
                .iter()
                .find(|r| r.vault_path == outcome.vault_path)
                .map(|r| RelockDefaults {
                    id: r.id.clone(),
                    mode: r.lock_mode,
                    hide_mode: r.hide_mode,
                    obfuscate_name: r.obfuscate_name,
                    create_recovery: r.create_recovery,
                    delete_protected: r.delete_protected,
                    reuse_recovery_key: r.reuse_recovery_key,
                    profile_id: r.profile_id.clone(),
                    password_hint: r.password_hint.clone().or_else(|| header_hint.clone()),
                });
            if let Some(info) = found {
                let _ = store.set_record_auto_lock(&info.id, outcome.auto_lock_secs);
                let _ = store.set_record_state(&info.id, ItemState::Unlocked);
                let _ = save_store_locked(&self.db_path, store);
                relock_info = Some(info);
            } else if let Ok(id) = store.upsert_record(NewRecord {
                display_name: outcome.display_name.clone(),
                item_kind: outcome.item_kind,
                lock_mode: outcome.lock_mode,
                original_path: outcome.restored_path.clone(),
                vault_path: outcome.vault_path.clone(),
                profile_id: None,
                auto_lock_secs: outcome.auto_lock_secs,
                hide_mode: HideMode::None,
                obfuscate_name: false,
                create_recovery: true,
                reuse_recovery_key: false,
                delete_protected: false,
                resume_path: None,
                password_hint: header_hint.clone(),
            }) {
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = save_store_locked(&self.db_path, store);
                relock_info = Some(RelockDefaults {
                    id,
                    mode: outcome.lock_mode,
                    hide_mode: HideMode::None,
                    obfuscate_name: false,
                    create_recovery: true,
                    delete_protected: false,
                    reuse_recovery_key: false,
                    profile_id: None,
                    password_hint: header_hint.clone(),
                });
            }
        } else {
            enqueue_event(
                &self.db_path,
                &PendingSyncEvent::Unlocked {
                    vault_path: outcome.vault_path.clone(),
                    restored_path: outcome.restored_path.clone(),
                    display_name: outcome.display_name.clone(),
                    item_kind: outcome.item_kind,
                    lock_mode: outcome.lock_mode,
                    auto_lock_secs: outcome.auto_lock_secs,
                },
            );
            if let Some(p) = self.presets.find_for_path(&outcome.vault_path) {
                let id = p.record_id.clone().unwrap_or_else(|| {
                    let h = crate::presets::hash_path(&outcome.restored_path);
                    format!("preset-{}", h.get(..16).unwrap_or("0"))
                });
                relock_info = Some(RelockDefaults {
                    id,
                    mode: p.mode,
                    hide_mode: p.hide_mode,
                    obfuscate_name: p.obfuscate_name,
                    create_recovery: p.create_recovery,
                    delete_protected: p.delete_protected,
                    reuse_recovery_key: p.reuse_recovery_key,
                    profile_id: p.profile_id.clone(),
                    password_hint: p.password_hint.clone().or_else(|| header_hint.clone()),
                });
            }
        }
        self.presets.mark_unlocked(
            &outcome.restored_path,
            &outcome.vault_path,
            &presets_dir_from_db(&self.db_path),
        );

        let settings = self.active_settings();
        let info = relock_info.unwrap_or_else(|| {
            let h = crate::presets::hash_path(&outcome.restored_path);
            RelockDefaults {
                id: format!("ad-hoc-{}", h.get(..16).unwrap_or("0")),
                mode: settings.default_lock_mode,
                hide_mode: settings.default_hide_mode,
                obfuscate_name: settings.obfuscate_vault_names,
                create_recovery: settings.default_create_recovery_key,
                delete_protected: settings.default_delete_protection,
                reuse_recovery_key: settings.default_reuse_recovery_key,
                profile_id: None,
                password_hint: header_hint,
            }
        });
        // Resolve effective timer as: item override -> profile override -> global default.
        let effective_timeout = resolve_effective_timeout(
            outcome.auto_lock_secs,
            self.resolve_profile_auto_lock(info.profile_id.as_deref()),
            settings,
        );
        if outcome.auto_lock_secs != Some(0)
            && let Some(pw) = &outcome.relock_password
        {
            let spec = RelockSpec {
                id: info.id,
                restored_path: outcome.restored_path.clone(),
                vault_path: outcome.vault_path.clone(),
                mode: info.mode,
                hide_mode: info.hide_mode,
                obfuscate_name: info.obfuscate_name,
                create_recovery: info.create_recovery,
                quick_header_bytes: settings.quick_header_mb.clamp(1, 64) * 1024 * 1024,
                password: pw.clone(),
                timeout_secs: effective_timeout.unwrap_or(0),
                delete_protected: info.delete_protected,
                reuse_recovery_key: info.reuse_recovery_key,
                profile_id: info.profile_id,
                password_hint: info.password_hint,
                item_auto_lock_secs: outcome.auto_lock_secs,
            };
            if effective_timeout.is_some() {
                schedule_relock(&self.db_path, &spec);
            } else {
                save_manual_relock(&self.db_path, &spec);
            }
        } else {
            cancel_relock(&self.db_path, &info.id);
        }
        self.sync_agent();
    }

    pub fn prepare_resume_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
    ) -> Result<ResumeJob, String> {
        let (rec, resume_path) = self.find_paused_record(secret_text)?;
        Ok(ResumeJob {
            source_path: rec.original_path.clone(),
            resume_path,
            secret: Zeroizing::new(secret_text.to_owned()),
            use_recovery,
            hide_mode: rec.hide_mode,
            delete_protected: rec.delete_protected,
            profile_id: rec.profile_id.clone(),
            auto_lock_secs: rec.auto_lock_secs,
            obfuscate_name: rec.obfuscate_name,
            create_recovery: rec.create_recovery,
            reuse_recovery_key: rec.reuse_recovery_key,
            password_hint: rec.password_hint.clone(),
            progress: ProgressTracker::new(),
        })
    }

    pub fn prepare_rollback_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
    ) -> Result<RollbackJob, String> {
        let (rec, resume_path) = self.find_paused_record(secret_text)?;
        Ok(RollbackJob {
            record_id: rec.id.clone(),
            source_path: rec.original_path.clone(),
            resume_path,
            secret: Zeroizing::new(secret_text.to_owned()),
            use_recovery,
            delete_protected: rec.delete_protected,
        })
    }

    pub fn commit_rollback_outcome(&mut self, record_id: &str) {
        if let Some(store) = self.store.as_mut() {
            let _ = store.set_record_state(record_id, ItemState::Unlocked);
            let _ = save_store_locked(&self.db_path, store);
            self.sync_presets();
        }
    }

    pub fn partition_targets(paths: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let mut locked = Vec::new();
        let mut unlocked = Vec::new();
        for p in paths {
            if let Some(target) = resolve_vault_target(&p) {
                locked.push(target);
            } else {
                unlocked.push(p);
            }
        }
        (locked, unlocked)
    }

    pub fn preferred_unlock_auto_lock(&self) -> Option<u64> {
        let path = self.pending_unlock_paths.first()?;
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store.records().iter().rev().find(|r| &r.vault_path == path)
        {
            return rec.auto_lock_secs;
        }
        self.presets
            .find_for_path(path)
            .and_then(|p| p.auto_lock_secs)
    }

    pub fn preferred_lock_defaults(&self) -> Option<LastLockDefaults> {
        // Load remembered per-item settings only on single-select so Explorer ordering never surprises the user.
        if self.pending_lock_paths.len() != 1 {
            return None;
        }
        let first = self.pending_lock_paths.first()?;
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store
                .records()
                .iter()
                .rev()
                .find(|r| &r.original_path == first)
        {
            let profile_index = rec
                .profile_id
                .as_deref()
                .and_then(|pid| store.profiles().iter().position(|p| p.id == pid))
                .map(|i| i + 1);
            return Some(LastLockDefaults {
                profile_index,
                mode: rec.lock_mode,
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
                reuse_recovery_key: rec.reuse_recovery_key,
                password_hint: rec.password_hint.clone(),
            });
        }
        let preset = self.presets.find_for_path(first)?;
        let profile_index = preset
            .profile_id
            .as_deref()
            .and_then(|pid| self.presets.profiles.iter().position(|p| p.id == pid))
            .map(|i| i + 1);
        Some(LastLockDefaults {
            profile_index,
            mode: preset.mode,
            hide_mode: preset.hide_mode,
            obfuscate_name: preset.obfuscate_name,
            create_recovery: preset.create_recovery,
            auto_lock_secs: preset.auto_lock_secs,
            delete_protected: preset.delete_protected,
            reuse_recovery_key: preset.reuse_recovery_key,
            password_hint: preset.password_hint.clone(),
        })
    }

    pub fn profile_hint(&self, profile_index: usize) -> Option<String> {
        if profile_index == 0 {
            return None;
        }
        if let Some(store) = self.store.as_ref() {
            return store
                .profiles()
                .get(profile_index - 1)
                .and_then(|p| p.hint.clone());
        }
        self.presets
            .profiles
            .get(profile_index - 1)
            .and_then(|p| p.hint.clone())
    }

    /// Reads the portable `.vfg` header hint first (works after any move/PC change),
    /// falling back to local DB/presets for NTFS-restricted single-file Shield Lock or legacy files.
    pub fn peek_unlock_hint(&self) -> Option<String> {
        if matches!(
            self.unlock_action_mode,
            crate::job_types::UnlockActionMode::Resume
                | crate::job_types::UnlockActionMode::Rollback
        ) {
            let id = self.pending_paused_record_id.as_deref()?;
            let store = self.store.as_ref()?;
            let rec = store.records().iter().find(|r| r.id == id)?;
            let rp = rec
                .resume_path
                .clone()
                .unwrap_or_else(|| resume_sibling_path(&rec.original_path));
            if let Ok(Some(hint)) = vault_core::peek_resume_hint(&rp) {
                return Some(hint);
            }
            return rec.password_hint.clone().or_else(|| {
                rec.profile_id
                    .as_deref()
                    .and_then(|pid| store.profiles().iter().find(|p| p.id == pid))
                    .and_then(|p| p.hint.clone())
            });
        }

        let path = self.pending_unlock_paths.first()?;
        if let Ok(Some(hint)) = vault_core::peek_vault_hint(path) {
            return Some(hint);
        }
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store.records().iter().rev().find(|r| &r.vault_path == path)
        {
            return rec.password_hint.clone().or_else(|| {
                rec.profile_id
                    .as_deref()
                    .and_then(|pid| store.profiles().iter().find(|p| p.id == pid))
                    .and_then(|p| p.hint.clone())
            });
        }
        let preset = self.presets.find_for_path(path)?;
        preset.password_hint.clone().or_else(|| {
            preset
                .profile_id
                .as_deref()
                .and_then(|pid| self.presets.profiles.iter().find(|p| p.id == pid))
                .and_then(|p| p.hint.clone())
        })
    }

    fn resolve_lock_secret(
        &self,
        typed_password: &str,
        profile_index: usize,
    ) -> Result<ResolvedLockSecret, String> {
        if profile_index > 0 {
            if let Some(store) = self.store.as_ref()
                && let Some(profile) = store.profiles().get(profile_index - 1)
            {
                let secret = if !typed_password.is_empty() {
                    Zeroizing::new(typed_password.to_owned())
                } else if let Ok(Some(saved)) = load_profile_secret(&profile.id) {
                    saved
                } else if let Some(cached) = &profile.cached_secret {
                    cached.clone()
                } else {
                    return Err(format!(
                        "Profile '{}' has no saved password. Type it below or recreate the profile.",
                        profile.name
                    ));
                };
                return Ok(ResolvedLockSecret {
                    secret,
                    profile_id: Some(profile.id.clone()),
                });
            }
            if let Some(preset) = self.presets.profiles.get(profile_index - 1) {
                let secret = if !typed_password.is_empty() {
                    Zeroizing::new(typed_password.to_owned())
                } else if let Ok(Some(saved)) = load_profile_secret(&preset.id) {
                    saved
                } else {
                    return Err(format!(
                        "Profile '{}' has no saved password in OS keyring. Type it below.",
                        preset.name
                    ));
                };
                return Ok(ResolvedLockSecret {
                    secret,
                    profile_id: Some(preset.id.clone()),
                });
            }
        }
        if typed_password.is_empty() {
            return Err("Password cannot be empty.".to_owned());
        }
        Ok(ResolvedLockSecret {
            secret: Zeroizing::new(typed_password.to_owned()),
            profile_id: None,
        })
    }

    pub(super) fn resolve_profile_auto_lock(&self, profile_id: Option<&str>) -> Option<u64> {
        let pid = profile_id?;
        if let Some(store) = self.store.as_ref() {
            return store
                .profiles()
                .iter()
                .find(|p| p.id == pid)
                .and_then(|p| p.auto_lock_secs);
        }
        self.presets
            .profiles
            .iter()
            .find(|p| p.id == pid)
            .and_then(|p| p.auto_lock_secs)
    }

    pub fn default_profile_index(&self) -> usize {
        let Some(pid) = self.active_settings().default_profile_id.as_deref() else {
            return 0;
        };
        let pos = if let Some(store) = self.store.as_ref() {
            store.profiles().iter().position(|p| p.id == pid)
        } else {
            self.presets.profiles.iter().position(|p| p.id == pid)
        };
        pos.map_or(0, |i| i + 1)
    }

    fn find_paused_record(&self, secret_text: &str) -> Result<(&VaultRecord, PathBuf), String> {
        if secret_text.is_empty() {
            return Err("Password or Recovery Key cannot be empty.".to_owned());
        }
        let id = self
            .pending_paused_record_id
            .as_deref()
            .ok_or_else(|| "No paused item selected.".to_owned())?;
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        let rec = store
            .records()
            .iter()
            .find(|r| r.id == id)
            .ok_or("Paused record not found.")?;
        let rp = rec
            .resume_path
            .clone()
            .unwrap_or_else(|| resume_sibling_path(&rec.original_path));
        Ok((rec, rp))
    }
}
