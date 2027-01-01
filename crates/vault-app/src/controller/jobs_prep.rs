use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use vault_core::{
    LockMode, ProgressTracker, is_drive_root, is_os_drive, resolve_vault_target,
    resume_sibling_path,
};
use vault_db::{HideMode, ItemState, NewRecord, VaultRecord};
use zeroize::Zeroizing;

use super::{AppController, resolve_effective_timeout, save_store_locked, sync_record_recovery};
use crate::job_types::{
    LastLockDefaults, LockJob, LockJobOutcome, LockRequest, ResumeJob, RollbackJob, UnlockBatchJob,
    UnlockJobOutcome,
};
use crate::pending_sync::{
    PendingRecordData, PendingSyncEvent, enqueue_event, load_profile_secret_local,
};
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
        if !outcome.is_paused
            && let Some(first_vp) = outcome.first_vault_path.clone()
        {
            self.last_locked_vault_path = Some(first_vp);
        }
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
        auto_lock_secs: Option<Option<u64>>,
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
        self.had_mixed_unlocks = !self.pending_lock_paths.is_empty() && !paths.is_empty();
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

    pub fn remaining_lock_groups(&self) -> usize {
        self.pending_lock_queue.len()
    }

    pub fn lock_group_progress(&self) -> (usize, usize) {
        (self.lock_group_index, self.lock_group_total)
    }

    pub fn can_merge_lock_groups(&self) -> bool {
        !self.has_drive_in_pending_lock()
            && self
                .pending_lock_queue
                .iter()
                .any(|g| g.iter().all(|p| !is_drive_root(p)))
    }

    pub fn mergeable_item_count(&self) -> usize {
        let current = if self.has_drive_in_pending_lock() {
            0
        } else {
            self.pending_lock_paths.len()
        };
        let queued: usize = self
            .pending_lock_queue
            .iter()
            .filter(|g| g.iter().all(|p| !is_drive_root(p)))
            .map(Vec::len)
            .sum();
        current + queued
    }

    /// Partitions unlocked items into deterministic first-appearance groups sharing identical
    /// settings, separating drives from files/folders and excluding OS drives upfront.
    /// Returns the number of skipped OS drive paths.
    pub fn set_lock_targets_smart(&mut self, paths: Vec<PathBuf>) -> usize {
        let mut seen = HashSet::new();
        let mut skipped_os_drives = 0usize;
        let mut groups: Vec<(LockPresetSignature, Vec<PathBuf>)> = Vec::new();

        for path in paths {
            if !seen.insert(path.clone()) {
                continue;
            }
            if is_drive_root(&path) && is_os_drive(&path) {
                skipped_os_drives += 1;
                continue;
            }
            let sig = self.lock_signature_for_path(&path);
            if let Some((_, bucket)) = groups.iter_mut().find(|(existing, _)| existing == &sig) {
                bucket.push(path);
            } else {
                groups.push((sig, vec![path]));
            }
        }

        self.pending_lock_queue.clear();
        self.had_mixed_unlocks = false;
        self.last_locked_vault_path = None;
        let total = groups.len();
        self.lock_group_total = total;
        if let Some((_, first)) = groups.first_mut() {
            self.pending_lock_paths = std::mem::take(first);
            self.lock_group_index = 1;
            for (_, rest) in groups.into_iter().skip(1) {
                self.pending_lock_queue.push_back(rest);
            }
        } else {
            self.pending_lock_paths.clear();
            self.lock_group_index = 0;
        }
        skipped_os_drives
    }

    pub fn advance_lock_group(&mut self) -> bool {
        if let Some(next) = self.pending_lock_queue.pop_front() {
            self.pending_lock_paths = next;
            self.lock_group_index += 1;
            true
        } else {
            self.pending_lock_paths.clear();
            self.lock_group_index = 0;
            self.lock_group_total = 0;
            false
        }
    }

    pub fn skip_current_lock_group(&mut self) -> bool {
        self.advance_lock_group()
    }

    pub fn merge_item_lock_groups(&mut self) -> bool {
        if !self.can_merge_lock_groups() {
            return false;
        }
        let mut kept_drives = std::collections::VecDeque::new();
        while let Some(group) = self.pending_lock_queue.pop_front() {
            if group.iter().any(|p| is_drive_root(p)) {
                kept_drives.push_back(group);
            } else {
                self.pending_lock_paths.extend(group);
            }
        }
        self.pending_lock_queue = kept_drives;
        self.lock_group_total = self.lock_group_index + self.pending_lock_queue.len();
        true
    }

    pub fn clear_lock_queue(&mut self) {
        self.pending_lock_paths.clear();
        self.pending_lock_queue.clear();
        self.lock_group_index = 0;
        self.lock_group_total = 0;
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
            saved_auto_lock_secs: Option<u64>,
        }

        let header_hint = vault_core::peek_vault_hint(&outcome.vault_path)
            .ok()
            .flatten();
        let chosen_auto = (!outcome.preserve_item_auto_lock).then_some(outcome.auto_lock_secs);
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
                    saved_auto_lock_secs: chosen_auto.unwrap_or(r.auto_lock_secs),
                });
            if let Some(info) = found {
                if !outcome.preserve_item_auto_lock {
                    let _ = store.set_record_auto_lock(&info.id, outcome.auto_lock_secs);
                }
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
                auto_lock_secs: chosen_auto.flatten(),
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
                    saved_auto_lock_secs: chosen_auto.flatten(),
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
                    preserve_auto_lock: outcome.preserve_item_auto_lock,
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
                    saved_auto_lock_secs: chosen_auto.unwrap_or(p.auto_lock_secs),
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
                saved_auto_lock_secs: chosen_auto.flatten(),
            }
        });
        // Resolve effective timer as: item override -> profile override -> global default.
        let effective_timeout = resolve_effective_timeout(
            info.saved_auto_lock_secs,
            self.resolve_profile_auto_lock(info.profile_id.as_deref()),
            settings,
        );
        if info.saved_auto_lock_secs != Some(0)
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
                item_auto_lock_secs: info.saved_auto_lock_secs,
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

    pub fn unlock_auto_lock_consensus(&self) -> UnlockAutoLockConsensus {
        let Some(first) = self.pending_unlock_paths.first() else {
            return UnlockAutoLockConsensus::Uniform(None);
        };
        let expected = self.saved_auto_lock_for_vault(first);
        for path in self.pending_unlock_paths.iter().skip(1) {
            if self.saved_auto_lock_for_vault(path) != expected {
                return UnlockAutoLockConsensus::Mixed;
            }
        }
        UnlockAutoLockConsensus::Uniform(expected)
    }

    fn saved_auto_lock_for_vault(&self, path: &Path) -> Option<u64> {
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store.records().iter().rev().find(|r| r.vault_path == path)
        {
            return rec.auto_lock_secs;
        }
        self.presets
            .find_for_path(path)
            .and_then(|p| p.auto_lock_secs)
    }

    pub fn preferred_lock_defaults(&self) -> Option<LastLockDefaults> {
        let first = self.pending_lock_paths.first()?;
        Some(self.effective_lock_defaults_for_path(first))
    }

    fn effective_lock_defaults_for_path(&self, path: &Path) -> LastLockDefaults {
        let is_drive = is_drive_root(path);
        let clamp_drive_mode = |mode: LockMode| {
            if is_drive && mode == LockMode::FullStream {
                LockMode::QuickHeader
            } else {
                mode
            }
        };

        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store
                .records()
                .iter()
                .rev()
                .find(|r| r.original_path == path)
        {
            let profile_index = rec
                .profile_id
                .as_deref()
                .and_then(|pid| store.profiles().iter().position(|p| p.id == pid))
                .map(|i| i + 1);
            return LastLockDefaults {
                profile_index,
                mode: clamp_drive_mode(rec.lock_mode),
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
                reuse_recovery_key: rec.reuse_recovery_key,
                password_hint: rec.password_hint.clone(),
            };
        }
        if let Some(preset) = self.presets.find_for_path(path) {
            let profile_index = preset
                .profile_id
                .as_deref()
                .and_then(|pid| self.profile_id_index(pid))
                .map(|i| i + 1);
            return LastLockDefaults {
                profile_index,
                mode: clamp_drive_mode(preset.mode),
                hide_mode: preset.hide_mode,
                obfuscate_name: preset.obfuscate_name,
                create_recovery: preset.create_recovery,
                auto_lock_secs: preset.auto_lock_secs,
                delete_protected: preset.delete_protected,
                reuse_recovery_key: preset.reuse_recovery_key,
                password_hint: preset.password_hint.clone(),
            };
        }

        let settings = self.active_settings();
        let def_idx = self.default_profile_index();
        LastLockDefaults {
            profile_index: (def_idx > 0).then_some(def_idx),
            mode: clamp_drive_mode(settings.default_lock_mode),
            hide_mode: settings.default_hide_mode,
            obfuscate_name: settings.obfuscate_vault_names,
            create_recovery: settings.default_create_recovery_key,
            auto_lock_secs: None,
            delete_protected: settings.default_delete_protection,
            reuse_recovery_key: settings.default_reuse_recovery_key,
            password_hint: self.profile_hint(def_idx),
        }
    }

    fn profile_id_index(&self, pid: &str) -> Option<usize> {
        if let Some(store) = self.store.as_ref() {
            store.profiles().iter().position(|p| p.id == pid)
        } else {
            self.presets.profiles.iter().position(|p| p.id == pid)
        }
    }

    fn profile_id_for_index(&self, profile_index: Option<usize>) -> Option<String> {
        let idx = profile_index.filter(|&i| i > 0)? - 1;
        if let Some(store) = self.store.as_ref() {
            store.profiles().get(idx).map(|p| p.id.clone())
        } else {
            self.presets.profiles.get(idx).map(|p| p.id.clone())
        }
    }

    fn lock_signature_for_path(&self, path: &Path) -> LockPresetSignature {
        let defaults = self.effective_lock_defaults_for_path(path);
        LockPresetSignature {
            class: if is_drive_root(path) {
                LockTargetClass::Drive
            } else {
                LockTargetClass::Item
            },
            profile_id: self.profile_id_for_index(defaults.profile_index),
            mode: defaults.mode,
            hide_mode: defaults.hide_mode,
            obfuscate_name: defaults.obfuscate_name,
            create_recovery: defaults.create_recovery,
            auto_lock_secs: defaults.auto_lock_secs,
            delete_protected: defaults.delete_protected,
            reuse_recovery_key: defaults.reuse_recovery_key,
            password_hint: defaults
                .password_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }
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

        if self.pending_unlock_paths.len() <= 1 {
            let path = self.pending_unlock_paths.first()?;
            return self.hint_for_single_vault(path);
        }
        let mut collected: Vec<(String, String)> = Vec::new();
        for path in &self.pending_unlock_paths {
            if let Some(hint) = self.hint_for_single_vault(path) {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("container")
                    .to_owned();
                collected.push((name, hint));
            }
        }
        if collected.is_empty() {
            return None;
        }
        let first_hint = &collected[0].1;
        if collected.iter().all(|(_, h)| h == first_hint) {
            return Some(first_hint.clone());
        }
        let lines: Vec<String> = collected
            .into_iter()
            .take(5)
            .map(|(name, hint)| format!("{name}: {hint}"))
            .collect();
        Some(lines.join("\n"))
    }

    fn hint_for_single_vault(&self, path: &Path) -> Option<String> {
        if let Ok(Some(hint)) = vault_core::peek_vault_hint(path) {
            return Some(hint);
        }
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store.records().iter().rev().find(|r| r.vault_path == path)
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
                } else if let Some(saved) = load_profile_secret_local(&self.db_path, &profile.id) {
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
                } else if let Some(saved) = load_profile_secret_local(&self.db_path, &preset.id) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockAutoLockConsensus {
    Uniform(Option<u64>),
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockTargetClass {
    Item,
    Drive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockPresetSignature {
    class: LockTargetClass,
    profile_id: Option<String>,
    mode: LockMode,
    hide_mode: HideMode,
    obfuscate_name: bool,
    create_recovery: bool,
    auto_lock_secs: Option<u64>,
    delete_protected: bool,
    reuse_recovery_key: bool,
    password_hint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::ItemKind;

    #[test]
    fn smart_grouping_splits_distinct_presets_and_merges_items_safely() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "vf-smart-lock-{}",
            vault_core::crypto::hex_encode(
                &vault_core::crypto::random_bytes::<4>().unwrap_or([1; 4])
            )
        ));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("vault-db.vdb");
        let mut ctrl = AppController::for_test(db_path)?;

        let a1 = dir.join("a1.txt");
        let a2 = dir.join("a2.txt");
        let b1 = dir.join("b1.txt");
        let b2 = dir.join("b2.txt");
        let untracked = dir.join("new.txt");

        let add_rec = |ctrl: &mut AppController, p: &Path, mode: LockMode, hint: Option<&str>| {
            let store = ctrl.store.as_mut().ok_or("no store")?;
            store
                .add_record(NewRecord {
                    display_name: p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    item_kind: ItemKind::File,
                    lock_mode: mode,
                    original_path: p.to_path_buf(),
                    vault_path: p.with_extension("vfg"),
                    profile_id: None,
                    auto_lock_secs: None,
                    hide_mode: HideMode::None,
                    obfuscate_name: false,
                    create_recovery: true,
                    delete_protected: false,
                    reuse_recovery_key: false,
                    resume_path: None,
                    password_hint: hint.map(str::to_owned),
                })
                .map_err(|e| e.to_string())
        };

        // Group A (QuickHeader + hint "alpha"), Group B (ShieldAcl + hint "beta"), and 1 untracked.
        add_rec(&mut ctrl, &a1, LockMode::QuickHeader, Some("alpha"))?;
        add_rec(&mut ctrl, &b1, LockMode::ShieldAcl, Some("beta"))?;
        add_rec(&mut ctrl, &a2, LockMode::QuickHeader, Some("alpha"))?;
        add_rec(&mut ctrl, &b2, LockMode::ShieldAcl, Some("beta"))?;

        let skipped = ctrl.set_lock_targets_smart(vec![
            a1.clone(),
            b1.clone(),
            a2.clone(),
            b2.clone(),
            untracked.clone(),
        ]);
        assert_eq!(skipped, 0);
        assert_eq!(ctrl.lock_group_progress(), (1, 3));
        assert_eq!(ctrl.pending_lock_paths, vec![a1, a2]);
        assert_eq!(
            ctrl.preferred_lock_defaults().map(|d| d.mode),
            Some(LockMode::QuickHeader)
        );
        assert!(ctrl.can_merge_lock_groups());
        assert_eq!(ctrl.mergeable_item_count(), 5);

        assert!(ctrl.advance_lock_group());
        assert_eq!(ctrl.lock_group_progress(), (2, 3));
        assert_eq!(ctrl.pending_lock_paths, vec![b1, b2]);
        assert_eq!(
            ctrl.preferred_lock_defaults().map(|d| d.mode),
            Some(LockMode::ShieldAcl)
        );

        assert!(ctrl.advance_lock_group());
        assert_eq!(ctrl.lock_group_progress(), (3, 3));
        assert_eq!(ctrl.pending_lock_paths, vec![untracked.clone()]);
        assert_eq!(
            ctrl.preferred_lock_defaults().map(|d| d.mode),
            Some(LockMode::FullStream)
        );
        assert!(!ctrl.advance_lock_group());

        // Merging combines remaining item groups into the current group cleanly.
        ctrl.set_lock_targets_smart(vec![dir.join("a1.txt"), dir.join("b1.txt"), untracked]);
        assert_eq!(ctrl.lock_group_progress(), (1, 3));
        assert!(ctrl.merge_item_lock_groups());
        assert_eq!(ctrl.lock_group_progress(), (1, 1));
        assert_eq!(ctrl.pending_lock_paths.len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unlock_consensus_and_multi_hint_work_across_mixed_containers() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "vf-smart-unlock-{}",
            vault_core::crypto::hex_encode(
                &vault_core::crypto::random_bytes::<4>().unwrap_or([2; 4])
            )
        ));
        let _ = std::fs::create_dir_all(&dir);
        let mut ctrl = AppController::for_test(dir.join("vault-db.vdb"))?;

        let v1 = dir.join("one.vfg");
        let v2 = dir.join("two.vfg");
        let v3 = dir.join("three.vfg");
        let add_rec =
            |ctrl: &mut AppController, vp: &Path, auto: Option<u64>, hint: Option<&str>| {
                let store = ctrl.store.as_mut().ok_or("no store")?;
                store
                    .add_record(NewRecord {
                        display_name: vp
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                        item_kind: ItemKind::File,
                        lock_mode: LockMode::FullStream,
                        original_path: vp.with_extension("txt"),
                        vault_path: vp.to_path_buf(),
                        profile_id: None,
                        auto_lock_secs: auto,
                        hide_mode: HideMode::None,
                        obfuscate_name: false,
                        create_recovery: true,
                        delete_protected: false,
                        reuse_recovery_key: false,
                        resume_path: None,
                        password_hint: hint.map(str::to_owned),
                    })
                    .map_err(|e| e.to_string())
            };
        add_rec(&mut ctrl, &v1, Some(60), None)?;
        add_rec(&mut ctrl, &v2, Some(60), Some("shared"))?;
        add_rec(&mut ctrl, &v3, Some(300), Some("usb"))?;

        ctrl.set_unlock_targets(vec![v1.clone(), v2.clone()]);
        assert_eq!(
            ctrl.unlock_auto_lock_consensus(),
            UnlockAutoLockConsensus::Uniform(Some(60))
        );
        assert_eq!(ctrl.peek_unlock_hint(), Some("shared".to_owned()));

        ctrl.set_unlock_targets(vec![v1, v2, v3]);
        assert_eq!(
            ctrl.unlock_auto_lock_consensus(),
            UnlockAutoLockConsensus::Mixed
        );
        assert_eq!(
            ctrl.peek_unlock_hint(),
            Some("two.vfg: shared\nthree.vfg: usb".to_owned())
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
