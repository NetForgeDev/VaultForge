use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vault_core::crypto::generate_recovery_key;
use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    KdfParams, LockMode, ProgressTracker, inspect_resume, is_drive_root, resolve_vault_target,
    resume_sibling_path,
};
use vault_db::{
    HideMode, ItemAvailability, ItemState, NewProfile, NewRecord, PasswordProfile, VaultRecord,
    VaultStore, export_backup_text, import_backup_text,
};
use vault_platform::{
    IntegrationConfig, PlatformAdapter, current_platform, delete_profile_secret,
    delete_recovery_key, load_profile_secret, load_recovery_key, store_profile_secret,
    store_recovery_key,
};
use zeroize::Zeroizing;

use crate::job_types::{
    LastLockDefaults, LockJob, LockJobOutcome, LockRequest, ResumeJob, RollbackJob, SettingsUpdate,
    UnlockActionMode, UnlockBatchJob, UnlockJobOutcome,
};
use crate::pending_sync::{
    PendingRecordData, PendingSyncEvent, drain_events, enqueue_event, has_pending_events,
    with_state_lock,
};
use crate::presets::{ItemLockPreset, PublicPresets, presets_dir_from_db};
use crate::relock::{
    RelockSpec, cancel_relock, clear_all_relocks, load_queue, notify_agent_state,
    save_manual_relock, schedule_relock,
};

struct ResolvedLockSecret {
    secret: Zeroizing<String>,
    profile_id: Option<String>,
    auto_lock_secs: Option<u64>,
}

pub struct AppController {
    platform: Box<dyn PlatformAdapter>,
    pub db_path: PathBuf,
    pub store: Option<VaultStore>,
    pub pending_lock_paths: Vec<PathBuf>,
    pending_unlock_paths: Vec<PathBuf>,
    pub unlock_action_mode: UnlockActionMode,
    pub pending_paused_record_id: Option<String>,
    pub presets: PublicPresets,
    pub selected_record_ids: std::collections::HashSet<String>,
}

impl AppController {
    pub fn new() -> Result<Self, String> {
        let platform = current_platform();
        let paths = platform.app_paths().map_err(|e| e.to_string())?;
        let encrypted = VaultStore::is_encrypted(&paths.db_path).map_err(|e| e.to_string())?;
        let store = if encrypted {
            None
        } else {
            Some(VaultStore::open_or_create(&paths.db_path, None).map_err(|e| e.to_string())?)
        };
        let mut presets = PublicPresets::load(&paths.config_dir);
        if let Some(s) = &store {
            presets.sync_from_store(s, &paths.config_dir);
        }

        let mut ctrl = Self {
            platform,
            db_path: paths.db_path,
            store,
            pending_lock_paths: Vec::new(),
            pending_unlock_paths: Vec::new(),
            unlock_action_mode: UnlockActionMode::Unlock,
            pending_paused_record_id: None,
            presets,
            selected_record_ids: std::collections::HashSet::new(),
        };
        ctrl.flush_pending_sync();
        ctrl.scan_interrupted_journals();
        Ok(ctrl)
    }

    pub fn needs_master_password(&self) -> bool {
        self.store.is_none()
    }

    pub fn unlock_master(&mut self, password: &str) -> Result<(), String> {
        let store =
            VaultStore::open_or_create(&self.db_path, Some(password)).map_err(|e| e.to_string())?;
        self.store = Some(store);
        self.sync_presets();
        self.flush_pending_sync();
        self.scan_interrupted_journals();
        Ok(())
    }

    pub fn sync_presets(&mut self) {
        if let Some(store) = &self.store {
            self.presets
                .sync_from_store(store, &presets_dir_from_db(&self.db_path));
        }
    }

    pub fn db_modified_time(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.db_path).ok()?.modified().ok()
    }

    pub fn reload_if_externally_changed(&mut self, last_mtime: &mut Option<SystemTime>) -> bool {
        if self.store.is_none() {
            return false;
        }
        if has_pending_events(&self.db_path) {
            self.flush_pending_sync();
            *last_mtime = self.db_modified_time();
            return true;
        }
        let current = self.db_modified_time();
        if current == *last_mtime {
            return false;
        }
        *last_mtime = current;
        if self
            .store
            .as_ref()
            .is_some_and(VaultStore::has_master_password)
        {
            return false;
        }
        if let Ok(reloaded) = VaultStore::open_or_create(&self.db_path, None) {
            self.store = Some(reloaded);
            self.sync_presets();
            return true;
        }
        false
    }

    pub fn flush_pending_sync(&mut self) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let events = drain_events(&self.db_path);
        if events.is_empty() {
            return;
        }
        for event in events {
            match event {
                PendingSyncEvent::Locked(data) => {
                    let (rec, recovery_key) = data.into_parts();
                    let create_rec = rec.create_recovery;
                    let paused_rp = rec.resume_path.clone();
                    if let Ok(id) = store.upsert_record(rec) {
                        if let Some(rp) = paused_rp {
                            let _ = store.set_record_paused(&id, rp);
                        }
                        sync_record_recovery(&id, create_rec, recovery_key);
                    }
                }
                PendingSyncEvent::Unlocked {
                    vault_path,
                    restored_path,
                    display_name,
                    item_kind,
                    lock_mode,
                    auto_lock_secs,
                } => {
                    let found_id = store
                        .records()
                        .iter()
                        .find(|r| r.vault_path == vault_path || r.original_path == restored_path)
                        .map(|r| r.id.clone());
                    let target_id = found_id.or_else(|| {
                        store
                            .upsert_record(NewRecord {
                                display_name,
                                item_kind,
                                lock_mode,
                                original_path: restored_path,
                                vault_path,
                                profile_id: None,
                                auto_lock_secs,
                                hide_mode: HideMode::None,
                                obfuscate_name: false,
                                create_recovery: true,
                                reuse_recovery_key: false,
                                delete_protected: false,
                                resume_path: None,
                            })
                            .ok()
                    });
                    if let Some(id) = target_id {
                        let _ = store.set_record_auto_lock(&id, auto_lock_secs);
                        let _ = store.set_record_state(&id, ItemState::Unlocked);
                    }
                }
            }
        }
        let _ = save_store_locked(&self.db_path, store);
        self.sync_presets();
    }

    pub fn scan_interrupted_journals(&mut self) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let updates: Vec<(String, PathBuf)> = store
            .records()
            .iter()
            .filter(|r| r.state != ItemState::Paused)
            .filter_map(|r| {
                let candidate = resume_sibling_path(&r.original_path);
                (candidate.exists() && inspect_resume(&candidate).is_ok())
                    .then(|| (r.id.clone(), candidate))
            })
            .collect();
        if updates.is_empty() {
            return;
        }
        for (id, rp) in updates {
            let _ = store.set_record_paused(&id, rp);
        }
        let _ = save_store_locked(&self.db_path, store);
        self.sync_presets();
    }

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
        let ResolvedLockSecret {
            secret,
            profile_id,
            auto_lock_secs,
        } = self.resolve_lock_secret(req.typed_password, req.profile_index)?;
        let quick_mb = self.active_settings().quick_header_mb.clamp(1, 64);
        let bundle = req.bundle_multi && !self.has_drive_in_pending_lock();
        let mut existing_recovery_keys = std::collections::HashMap::new();
        if req.create_recovery && req.reuse_recovery_key && !bundle {
            for p in &unlocked_paths {
                if let Some(rk) = self.find_saved_recovery_key_for_source(p) {
                    existing_recovery_keys.insert(p.clone(), rk);
                }
            }
        }

        Ok(LockJob {
            paths: unlocked_paths,
            skipped_already_locked: skipped.len(),
            secret,
            profile_id,
            auto_lock_secs: req.auto_lock_secs.or(auto_lock_secs),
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
        })
    }

    pub fn commit_lock_outcome(&mut self, outcome: LockJobOutcome) {
        self.pending_lock_paths.clear();
        let dir = presets_dir_from_db(&self.db_path);
        for (rec, recovery_key) in outcome.new_records {
            let orig_path = rec.original_path.clone();
            let vault_path = rec.vault_path.clone();
            let create_rec = rec.create_recovery;
            let paused_rp = rec.resume_path.clone();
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
            };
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
        let mut relock_info = None;
        if let Some(store) = self.store.as_mut() {
            let found = store
                .records()
                .iter()
                .find(|r| r.vault_path == outcome.vault_path)
                .map(|r| {
                    (
                        r.id.clone(),
                        r.lock_mode,
                        r.hide_mode,
                        r.obfuscate_name,
                        r.create_recovery,
                        r.delete_protected,
                        r.reuse_recovery_key,
                    )
                });
            if let Some((
                id,
                mode,
                hide_mode,
                obfuscate_name,
                create_recovery,
                delete_protected,
                reuse_recovery_key,
            )) = found
            {
                let _ = store.set_record_auto_lock(&id, outcome.auto_lock_secs);
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = save_store_locked(&self.db_path, store);
                relock_info = Some((
                    id,
                    mode,
                    hide_mode,
                    obfuscate_name,
                    create_recovery,
                    delete_protected,
                    reuse_recovery_key,
                ));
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
            }) {
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = save_store_locked(&self.db_path, store);
                relock_info = Some((
                    id,
                    outcome.lock_mode,
                    HideMode::None,
                    false,
                    true,
                    false,
                    false,
                ));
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
                    format!("preset-{:016x}", simple_path_hash(&outcome.restored_path))
                });
                relock_info = Some((
                    id,
                    p.mode,
                    p.hide_mode,
                    p.obfuscate_name,
                    p.create_recovery,
                    p.delete_protected,
                    p.reuse_recovery_key,
                ));
            }
        }
        self.presets.mark_unlocked(
            &outcome.restored_path,
            &outcome.vault_path,
            &presets_dir_from_db(&self.db_path),
        );

        let settings = self.active_settings();
        let effective_timeout = match outcome.auto_lock_secs {
            Some(0) => None,
            Some(secs) => Some(secs),
            None if settings.auto_lock_enabled && settings.default_auto_lock_secs > 0 => {
                Some(settings.default_auto_lock_secs)
            }
            None => None,
        };
        let (
            id,
            mode,
            hide_mode,
            obfuscate_name,
            create_recovery,
            delete_protected,
            reuse_recovery_key,
        ) = relock_info.unwrap_or_else(|| {
            (
                format!("ad-hoc-{:016x}", simple_path_hash(&outcome.restored_path)),
                settings.default_lock_mode,
                settings.default_hide_mode,
                settings.obfuscate_vault_names,
                settings.default_create_recovery_key,
                settings.default_delete_protection,
                settings.default_reuse_recovery_key,
            )
        });
        if outcome.auto_lock_secs != Some(0)
            && let Some(pw) = &outcome.relock_password
        {
            let spec = RelockSpec {
                id,
                restored_path: outcome.restored_path.clone(),
                vault_path: outcome.vault_path.clone(),
                mode,
                hide_mode,
                obfuscate_name,
                create_recovery,
                quick_header_bytes: settings.quick_header_mb.clamp(1, 64) * 1024 * 1024,
                password: pw.clone(),
                timeout_secs: effective_timeout.unwrap_or(0),
                delete_protected,
                reuse_recovery_key,
            };
            if effective_timeout.is_some() {
                schedule_relock(&self.db_path, &spec);
            } else {
                save_manual_relock(&self.db_path, &spec);
            }
        } else {
            cancel_relock(&self.db_path, &id);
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
        })
    }

    pub fn commit_rollback_outcome(&mut self, record_id: &str) {
        if let Some(store) = self.store.as_mut() {
            let _ = store.set_record_state(record_id, ItemState::Unlocked);
            let _ = save_store_locked(&self.db_path, store);
            self.sync_presets();
        }
    }

    pub fn add_profile(
        &mut self,
        name: String,
        password: &str,
        timeout_text: &str,
        default_mode: LockMode,
        hint: String,
    ) -> Result<(), String> {
        if name.trim().is_empty() || password.is_empty() {
            return Err("Profile name and password are required.".to_owned());
        }
        let auto_lock_secs = if timeout_text.trim().is_empty() {
            None
        } else {
            Some(
                timeout_text
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "Invalid timeout value.")?,
            )
        };
        let clean_hint = (!hint.trim().is_empty()).then(|| hint.trim().to_owned());
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        let id = store
            .add_profile(NewProfile {
                name,
                password,
                default_mode,
                auto_lock_secs,
                hint: clean_hint,
                cache_secret: false,
                kdf: KdfParams::default(),
            })
            .map_err(|e| e.to_string())?;
        if let Err(err) = store_profile_secret(&id, password) {
            let _ = store.remove_profile(&id);
            return Err(err.to_string());
        }
        if let Err(err) = save_store_locked(&db_path, store) {
            let _ = delete_profile_secret(&id);
            let _ = store.remove_profile(&id);
            return Err(err.to_string());
        }
        self.sync_presets();
        Ok(())
    }

    pub fn update_profile(
        &mut self,
        id: &str,
        name: String,
        password: &str,
        timeout_text: &str,
        default_mode: LockMode,
        hint: String,
    ) -> Result<(), String> {
        if name.trim().is_empty() {
            return Err("Profile name cannot be empty.".to_owned());
        }
        let auto_lock_secs = if timeout_text.trim().is_empty() {
            None
        } else {
            Some(
                timeout_text
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "Invalid timeout value.")?,
            )
        };
        let new_pw = (!password.is_empty()).then_some(password);
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        store
            .update_profile(
                id,
                &name,
                default_mode,
                auto_lock_secs,
                Some(hint.trim().to_owned()),
                new_pw,
            )
            .map_err(|e| e.to_string())?;
        if let Some(pw) = new_pw {
            store_profile_secret(id, pw).map_err(|e| e.to_string())?;
        }
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn profile_usage_count(&self, profile_id: &str) -> usize {
        self.store
            .as_ref()
            .map(|s| {
                s.records()
                    .iter()
                    .filter(|r| r.profile_id.as_deref() == Some(profile_id))
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn regenerate_record_recovery_key(
        &mut self,
        id: &str,
    ) -> Result<Zeroizing<String>, String> {
        let fresh = {
            let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
            let rec = store
                .records()
                .iter()
                .find(|r| r.id == id)
                .ok_or("Record not found.")?;
            if rec.state == ItemState::Locked {
                return Err(
                    "Unlock this item first, then click New Key (or lock with 'Keep same Recovery Key' unchecked)."
                        .to_owned(),
                );
            }
            generate_recovery_key().map_err(|e| e.to_string())?
        };
        store_recovery_key(id, fresh.as_str()).map_err(|e| e.to_string())?;
        if let Some(store) = self.store.as_mut() {
            let _ = store.set_record_reuse_recovery(id, true);
            let _ = save_store_locked(&self.db_path, store);
            self.sync_presets();
        }
        Ok(fresh)
    }

    fn find_saved_recovery_key_for_source(&self, src: &Path) -> Option<Zeroizing<String>> {
        if let Some(store) = self.store.as_ref()
            && let Some(rec) = store
                .records()
                .iter()
                .rev()
                .find(|r| r.original_path == src)
        {
            return load_recovery_key(&rec.id).ok().flatten();
        }
        let id = self
            .presets
            .find_for_path(src)
            .and_then(|p| p.record_id.as_deref())?;
        load_recovery_key(id).ok().flatten()
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        store.remove_profile(id).map_err(|e| e.to_string())?;
        let _ = delete_profile_secret(id);
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn remove_record(&mut self, id: &str) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        store.remove_record(id).map_err(|e| e.to_string())?;
        let _ = delete_recovery_key(id);
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        cancel_relock(&self.db_path, id);
        self.selected_record_ids.remove(id);
        self.sync_agent();
        self.sync_presets();
        Ok(())
    }

    pub fn clear_all_records(&mut self) -> Result<usize, String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        let ids: Vec<String> = store.records().iter().map(|r| r.id.clone()).collect();
        let count = ids.len();
        for id in ids {
            let _ = store.remove_record(&id);
            let _ = delete_recovery_key(&id);
        }
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        self.selected_record_ids.clear();
        clear_all_relocks(&self.db_path);
        self.sync_agent();
        self.sync_presets();
        Ok(count)
    }

    pub fn record_has_recovery_key(record_id: &str) -> bool {
        load_recovery_key(record_id).ok().flatten().is_some()
    }

    pub fn get_record_recovery_key(record_id: &str) -> Result<Zeroizing<String>, String> {
        load_recovery_key(record_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "No Recovery Key saved for this item.".to_owned())
    }

    pub fn reveal_record(&self, id: &str) -> Result<(), String> {
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        let rec = store
            .records()
            .iter()
            .find(|r| r.id == id)
            .ok_or("Record not found.")?;
        let path = match rec.state {
            ItemState::Locked => &rec.vault_path,
            ItemState::Unlocked | ItemState::Paused => &rec.original_path,
        };
        self.platform
            .reveal_in_file_manager(path)
            .map_err(|e| e.to_string())
    }

    pub fn save_settings(&mut self, update: &SettingsUpdate<'_>) -> Result<(), String> {
        let timeout = update
            .timeout_text
            .trim()
            .parse::<u64>()
            .map_err(|_| "Timeout must be a positive number of seconds.")?;
        let quick_mb = update
            .quick_header_mb_text
            .trim()
            .parse::<u64>()
            .map_err(|_| "Quick Lock header size must be a number (1-64 MB).")?
            .clamp(1, 64);

        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        let prev_auto_lock = store.settings().auto_lock_enabled;
        let prev_timeout = store.settings().default_auto_lock_secs;
        let s = store.settings_mut();
        s.auto_lock_enabled = update.auto_lock;
        s.default_auto_lock_secs = timeout;
        s.default_lock_mode = update.default_lock_mode;
        s.default_hide_mode = update.hide_mode;
        s.obfuscate_vault_names = update.obfuscate_names;
        s.quick_header_mb = quick_mb;
        s.check_updates_on_startup = update.check_updates;
        s.auto_close_after_action = update.auto_close;
        s.default_delete_protection = update.delete_protection;
        s.default_create_recovery_key = update.create_recovery;
        s.clear_recent_on_lock = update.clear_recent_on_lock;
        s.lock_on_close = update.lock_on_close;
        s.theme_index = update.theme_index;
        s.default_reuse_recovery_key = update.default_reuse_recovery_key;
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;

        if prev_auto_lock != update.auto_lock {
            if let Ok(exe) = std::env::current_exe() {
                let _ = self.platform.set_autostart_agent(&exe, update.auto_lock);
            }
            self.sync_agent();
        } else if prev_timeout != timeout && update.auto_lock {
            self.sync_agent();
        }
        self.sync_presets();
        Ok(())
    }

    pub fn export_backup_text(&self, password: &str) -> Result<String, String> {
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        let mut export_payload = store.payload().clone();
        for profile in &mut export_payload.profiles {
            if profile.cached_secret.is_none()
                && let Ok(Some(secret)) = load_profile_secret(&profile.id)
            {
                profile.cached_secret = Some(secret);
            }
        }
        export_backup_text(&export_payload, password, KdfParams::default())
            .map_err(|e| e.to_string())
    }

    pub fn import_backup_text(&mut self, text: &str, password: &str) -> Result<(), String> {
        let mut payload = import_backup_text(text, password).map_err(|e| e.to_string())?;
        let has_master = self
            .store
            .as_ref()
            .is_some_and(VaultStore::has_master_password);
        for profile in &mut payload.profiles {
            if let Some(secret) = &profile.cached_secret {
                let _ = store_profile_secret(&profile.id, secret.as_str());
                if !has_master {
                    profile.cached_secret = None;
                }
            }
        }
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        with_state_lock(&db_path, || store.replace_payload(payload)).map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn set_master_password(&mut self, password: &str) -> Result<(), String> {
        if password.is_empty() {
            return Err("Master Password cannot be empty.".to_owned());
        }
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        with_state_lock(&db_path, || {
            store.set_master_password(password, KdfParams::default())
        })
        .map_err(|e| e.to_string())
    }

    pub fn disable_master_password(&mut self) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        with_state_lock(&db_path, || store.disable_master_password(true)).map_err(|e| e.to_string())
    }

    pub fn register_shell(&self) -> Result<(), String> {
        if vault_platform::adapter::is_portable_mode() {
            return Err("Shell integration is disabled in portable mode.".to_owned());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        self.platform
            .register_shell_integration(&IntegrationConfig::new(exe, None))
            .map_err(|e| e.to_string())
    }

    pub fn unregister_shell(&self) -> Result<(), String> {
        self.platform
            .unregister_shell_integration(VAULT_EXTENSION)
            .map_err(|e| e.to_string())
    }

    pub fn open_url(&self, url: &str) -> Result<(), String> {
        self.platform.open_url(url).map_err(|e| e.to_string())
    }

    pub fn is_portable(&self) -> bool {
        vault_platform::adapter::is_portable_mode()
    }

    pub fn is_pending_lock_non_ntfs(&self) -> bool {
        cfg!(target_os = "windows")
            && self
                .pending_lock_paths
                .iter()
                .any(|p| !self.platform.supports_ntfs_acl(p))
    }

    pub fn lock_on_close_enabled(&self) -> bool {
        self.active_settings().lock_on_close
    }

    pub fn has_any_locked_items(&self) -> bool {
        if let Some(store) = self.store.as_ref() {
            return store.records().iter().any(|r| r.state == ItemState::Locked);
        }
        !self.presets.locked_hashes.is_empty()
    }

    pub fn toggle_record_selected(&mut self, id: &str) {
        if !self.selected_record_ids.remove(id) {
            self.selected_record_ids.insert(id.to_owned());
        }
    }

    pub fn select_all_records(&mut self) {
        if let Some(store) = self.store.as_ref() {
            self.selected_record_ids = store.records().iter().map(|r| r.id.clone()).collect();
        }
    }

    pub fn clear_record_selection(&mut self) {
        self.selected_record_ids.clear();
    }

    pub fn selected_lock_paths(&self) -> Vec<PathBuf> {
        let Some(store) = self.store.as_ref() else {
            return Vec::new();
        };
        store
            .records()
            .iter()
            .filter(|r| {
                self.selected_record_ids.contains(&r.id)
                    && r.state == ItemState::Unlocked
                    && r.original_path.exists()
            })
            .map(|r| r.original_path.clone())
            .collect()
    }

    pub fn selected_unlock_paths(&self) -> Vec<PathBuf> {
        let Some(store) = self.store.as_ref() else {
            return Vec::new();
        };
        store
            .records()
            .iter()
            .filter(|r| self.selected_record_ids.contains(&r.id) && r.state == ItemState::Locked)
            .map(|r| r.vault_path.clone())
            .collect()
    }

    pub fn remove_selected_records(&mut self) -> Result<usize, String> {
        let ids: Vec<String> = self.selected_record_ids.iter().cloned().collect();
        let count = ids.len();
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        for id in &ids {
            let _ = store.remove_record(id);
            let _ = delete_recovery_key(id);
        }
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        for id in &ids {
            cancel_relock(&self.db_path, id);
        }
        self.selected_record_ids.clear();
        self.sync_agent();
        self.sync_presets();
        Ok(count)
    }

    pub fn pick_file(&self, title: &str, vault_only: bool) -> Option<PathBuf> {
        self.platform.pick_file(title, vault_only)
    }

    pub fn pick_folder(&self, title: &str) -> Option<PathBuf> {
        self.platform.pick_folder(title)
    }

    pub fn primary_screen_size(&self) -> Option<(u32, u32)> {
        self.platform.primary_screen_size()
    }

    pub fn sync_agent(&self) {
        let queue_has_items = !load_queue(&self.db_path).is_empty();
        let store_needs = self
            .store
            .as_ref()
            .is_some_and(VaultStore::needs_background_agent);
        notify_agent_state(queue_has_items || store_needs);
    }

    pub fn profile_secret_label(profile: &PasswordProfile) -> &'static str {
        if load_profile_secret(&profile.id).ok().flatten().is_some() {
            "OS keyring"
        } else if profile.cached_secret.is_some() {
            "encrypted DB"
        } else {
            "prompt"
        }
    }

    pub fn record_status(rec: &VaultRecord) -> &'static str {
        if rec.check_availability() == ItemAvailability::Missing {
            "Missing"
        } else if rec.state == ItemState::Paused {
            "Paused"
        } else if rec.state == ItemState::Locked {
            "Locked"
        } else {
            "Unlocked"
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
                    auto_lock_secs: profile.auto_lock_secs,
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
                    auto_lock_secs: preset.auto_lock_secs,
                });
            }
        }
        if typed_password.is_empty() {
            return Err("Password cannot be empty.".to_owned());
        }
        Ok(ResolvedLockSecret {
            secret: Zeroizing::new(typed_password.to_owned()),
            profile_id: None,
            auto_lock_secs: None,
        })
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

    fn active_settings(&self) -> &vault_db::AppSettings {
        self.store
            .as_ref()
            .map(|s| s.settings())
            .unwrap_or(&self.presets.settings)
    }

    fn store_mut(&mut self) -> Result<&mut VaultStore, String> {
        self.store
            .as_mut()
            .ok_or_else(|| "Dashboard is locked.".to_owned())
    }
}

fn sync_record_recovery(id: &str, create_recovery: bool, recovery_key: Option<Zeroizing<String>>) {
    match recovery_key {
        Some(key) => {
            let _ = store_recovery_key(id, key.as_str());
        }
        None if !create_recovery => {
            let _ = delete_recovery_key(id);
        }
        None => {}
    }
}

fn save_store_locked(db_path: &Path, store: &VaultStore) -> vault_db::DbResult<()> {
    with_state_lock(db_path, || store.save())
}

fn simple_path_hash(path: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path.to_string_lossy()
        .to_ascii_lowercase()
        .hash(&mut hasher);
    hasher.finish()
}
