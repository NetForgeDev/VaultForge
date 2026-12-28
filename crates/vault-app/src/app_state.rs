use std::path::{Path, PathBuf};
use std::sync::Arc;

use vault_core::crypto::random_bytes;
use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    ItemKind, KdfParams, LockMode, LockOptions, ProgressTracker, SealedLockOutput, UnlockSecret,
    is_drive_root, is_locked_folder, is_sealed_stub, is_shield_footer, is_vault_file,
    lock_bundle_with_progress, lock_drive_in_place, lock_folder_in_place, lock_path,
    lock_sealed_path, lock_shield_file_in_place, peek_in_place_drive_subdirs,
    peek_sealed_storage_dir, unlock_drive_in_place, unlock_folder_in_place, unlock_sealed_path,
    unlock_vault_with_progress,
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

use crate::pending_sync::{PendingRecordData, PendingSyncEvent, drain_events, enqueue_event};
use crate::presets::{ItemLockPreset, PublicPresets, presets_dir_from_db};

const STEALTH_DIR_NAME: &str = ".vaultforge-data";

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
    pub progress: Arc<ProgressTracker>,
    pub delete_protected: bool,
}

pub struct LockJobOutcome {
    pub message: String,
    pub recovery_key: Option<Zeroizing<String>>,
    pub new_records: Vec<(NewRecord, Option<Zeroizing<String>>)>,
    pub first_vault_path: Option<PathBuf>,
    pub is_paused: bool,
}

pub struct UnlockJob {
    pub vault_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub progress: Arc<ProgressTracker>,
    pub auto_lock_secs: Option<u64>,
}

pub struct UnlockJobOutcome {
    pub message: String,
    pub vault_path: PathBuf,
    pub restored_path: PathBuf,
    pub auto_lock_secs: Option<u64>,
    pub relock_password: Option<Zeroizing<String>>,
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnlockActionMode {
    #[default]
    Unlock,
    Resume,
    Rollback,
}

pub struct ResumeJob {
    pub source_path: PathBuf,
    pub resume_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
    pub hide_mode: HideMode,
    pub delete_protected: bool,
    pub progress: Arc<ProgressTracker>,
}

pub struct RollbackJob {
    pub record_id: String,
    pub source_path: PathBuf,
    pub resume_path: PathBuf,
    pub secret: Zeroizing<String>,
    pub use_recovery: bool,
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
}

pub struct LastLockDefaults {
    pub profile_index: Option<usize>,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub auto_lock_secs: Option<u64>,
    pub delete_protected: bool,
}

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
    pub pending_unlock_path: Option<PathBuf>,
    pub presets: PublicPresets,
    pub unlock_action_mode: UnlockActionMode,
    pub pending_paused_record_id: Option<String>,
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
            pending_unlock_path: None,
            presets,
            unlock_action_mode: UnlockActionMode::Unlock,
            pending_paused_record_id: None,
        };
        ctrl.flush_pending_sync();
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

    pub fn db_modified_time(&self) -> Option<std::time::SystemTime> {
        std::fs::metadata(&self.db_path).ok()?.modified().ok()
    }

    pub fn reload_if_externally_changed(
        &mut self,
        last_mtime: &mut Option<std::time::SystemTime>,
    ) -> bool {
        if self.store.is_none() {
            return false;
        }
        if crate::pending_sync::has_pending_events(&self.db_path) {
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
                    let paused_rp = rec.resume_path.clone();
                    if let Ok(id) = store.upsert_record(rec) {
                        if let Some(rp) = paused_rp {
                            let _ = store.set_record_paused(&id, rp);
                        }
                        match recovery_key {
                            Some(key) => {
                                let _ = store_recovery_key(&id, key.as_str());
                            }
                            None => {
                                let _ = delete_recovery_key(&id);
                            }
                        }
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
                    let target_id = if let Some(id) = found_id {
                        Some(id)
                    } else {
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
                                delete_protected: false,
                                resume_path: None,
                            })
                            .ok()
                    };
                    if let Some(id) = target_id {
                        let _ = store.set_record_auto_lock(&id, auto_lock_secs);
                        let _ = store.set_record_state(&id, ItemState::Unlocked);
                    }
                }
            }
        }
        let _ = store.save();
        self.sync_presets();
    }

    /// Promotes any tracked record whose sibling `.vfg-resume` exists on disk (e.g. after power loss).
    pub fn scan_interrupted_journals(&mut self) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let mut updates = Vec::new();
        for rec in store.records() {
            if rec.state != ItemState::Paused {
                let candidate = vault_core::resume_sibling_path(&rec.original_path);
                if candidate.exists() && vault_core::inspect_resume(&candidate).is_ok() {
                    updates.push((rec.id.clone(), candidate));
                }
            }
        }
        if updates.is_empty() {
            return;
        }
        for (id, rp) in updates {
            let _ = store.set_record_paused(&id, rp);
        }
        let _ = store.save();
        self.sync_presets();
    }

    pub fn prepare_lock_job(&self, req: &LockRequest<'_>) -> Result<LockJob, String> {
        if self.pending_lock_paths.is_empty() {
            return Err("No items selected to lock.".to_owned());
        }

        // Prevent accidental double-locking when multi-selecting mixed files and .vfg containers.
        let mut unlocked_paths = Vec::new();
        let mut skipped = 0usize;
        for p in &self.pending_lock_paths {
            if is_vault_file(p) {
                skipped += 1;
            } else {
                unlocked_paths.push(p.clone());
            }
        }
        if unlocked_paths.is_empty() {
            return Err("Selected item(s) are already locked.".to_owned());
        }

        let ResolvedLockSecret {
            secret,
            profile_id,
            auto_lock_secs,
        } = self.resolve_lock_secret(req.typed_password, req.profile_index)?;
        let quick_mb = self
            .store
            .as_ref()
            .map(|s| s.settings().quick_header_mb)
            .unwrap_or(self.presets.settings.quick_header_mb)
            .clamp(1, 64);

        Ok(LockJob {
            paths: unlocked_paths,
            skipped_already_locked: skipped,
            secret,
            profile_id,
            auto_lock_secs: req.auto_lock_secs.or(auto_lock_secs),
            mode: req.mode,
            create_recovery: req.create_recovery,
            bundle_multi: req.bundle_multi,
            hide_mode: req.hide_mode,
            obfuscate_name: req.obfuscate_name,
            quick_header_bytes: quick_mb * 1024 * 1024,
            progress: ProgressTracker::new(),
            delete_protected: req.delete_protected,
        })
    }

    pub fn commit_lock_outcome(&mut self, outcome: LockJobOutcome) {
        self.pending_lock_paths.clear();
        let dir = presets_dir_from_db(&self.db_path);
        for (rec, recovery_key) in outcome.new_records {
            let preset = ItemLockPreset {
                profile_id: rec.profile_id.clone(),
                mode: rec.lock_mode,
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
            };
            self.presets
                .record_item_preset(&rec.original_path, &rec.vault_path, preset, &dir);
            let paused_rp = rec.resume_path.clone();
            if let Some(store) = self.store.as_mut() {
                if let Ok(id) = store.upsert_record(rec) {
                    if let Some(rp) = paused_rp {
                        let _ = store.set_record_paused(&id, rp);
                    } else {
                        crate::relock::cancel_relock(&self.db_path, &id);
                    }
                    match recovery_key {
                        Some(key) => {
                            let _ = store_recovery_key(&id, key.as_str());
                        }
                        None => {
                            let _ = delete_recovery_key(&id);
                        }
                    }
                }
            } else {
                // Queue inside the OS keyring so items locked while Master Password is active
                // appear cleanly once the Dashboard is unlocked.
                let data = PendingRecordData::from_new_record(&rec, recovery_key.as_ref());
                enqueue_event(&self.db_path, &PendingSyncEvent::Locked(data));
            }
        }
        if let Some(store) = self.store.as_ref() {
            let _ = store.save();
        }
    }

    pub fn prepare_unlock_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
        auto_lock_secs: Option<u64>,
    ) -> Result<UnlockJob, String> {
        let vault_path = self
            .pending_unlock_path
            .clone()
            .ok_or_else(|| "No container selected.".to_owned())?;
        if secret_text.is_empty() {
            return Err("Password or Recovery Key cannot be empty.".to_owned());
        }
        Ok(UnlockJob {
            vault_path,
            secret: Zeroizing::new(secret_text.to_owned()),
            use_recovery,
            progress: ProgressTracker::new(),
            auto_lock_secs,
        })
    }

    pub fn commit_unlock_outcome(&mut self, outcome: &UnlockJobOutcome) {
        let mut relock_info: Option<(String, LockMode, HideMode, bool, bool, bool)> = None;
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
                    )
                });
            if let Some((id, mode, hide_mode, obfuscate_name, create_recovery, delete_protected)) =
                found
            {
                let _ = store.set_record_auto_lock(&id, outcome.auto_lock_secs);
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = store.save();
                relock_info = Some((
                    id,
                    mode,
                    hide_mode,
                    obfuscate_name,
                    create_recovery,
                    delete_protected,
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
                delete_protected: false,
                resume_path: None,
            }) {
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = store.save();
                relock_info = Some((id, outcome.lock_mode, HideMode::None, false, true, false));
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
            if let Some(preset) = self.presets.find_for_path(&outcome.vault_path) {
                let fallback_id =
                    format!("preset-{:016x}", simple_path_hash(&outcome.restored_path));
                relock_info = Some((
                    fallback_id,
                    preset.mode,
                    preset.hide_mode,
                    preset.obfuscate_name,
                    preset.create_recovery,
                    preset.delete_protected,
                ));
            }
        }

        let settings = self
            .store
            .as_ref()
            .map(|s| s.settings())
            .unwrap_or(&self.presets.settings);
        let effective_timeout = match outcome.auto_lock_secs {
            Some(0) => None,
            Some(secs) => Some(secs),
            None if settings.auto_lock_enabled && settings.default_auto_lock_secs > 0 => {
                Some(settings.default_auto_lock_secs)
            }
            None => None,
        };

        if let Some((id, mode, hide_mode, obfuscate_name, create_recovery, delete_protected)) =
            relock_info
        {
            if let Some(timeout_secs) = effective_timeout
                && let Some(pw) = &outcome.relock_password
            {
                let quick_mb = settings.quick_header_mb.clamp(1, 64);
                let spec = crate::relock::RelockSpec {
                    id,
                    restored_path: outcome.restored_path.clone(),
                    vault_path: outcome.vault_path.clone(),
                    mode,
                    hide_mode,
                    obfuscate_name,
                    create_recovery,
                    quick_header_bytes: quick_mb * 1024 * 1024,
                    password: pw.to_string(),
                    timeout_secs,
                    delete_protected,
                };
                crate::relock::schedule_relock(&self.db_path, &spec);
            } else {
                crate::relock::cancel_relock(&self.db_path, &id);
            }
        } else if let Some(timeout_secs) = effective_timeout
            && let Some(pw) = &outcome.relock_password
        {
            let id = format!("ad-hoc-{:016x}", simple_path_hash(&outcome.restored_path));
            let quick_mb = settings.quick_header_mb.clamp(1, 64);
            let spec = crate::relock::RelockSpec {
                id,
                restored_path: outcome.restored_path.clone(),
                vault_path: outcome.vault_path.clone(),
                mode: settings.default_lock_mode,
                hide_mode: settings.default_hide_mode,
                obfuscate_name: settings.obfuscate_vault_names,
                create_recovery: settings.default_create_recovery_key,
                quick_header_bytes: quick_mb * 1024 * 1024,
                password: pw.to_string(),
                timeout_secs,
                delete_protected: settings.default_delete_protection,
            };
            crate::relock::schedule_relock(&self.db_path, &spec);
        }

        self.sync_agent();
    }

    pub fn add_profile(
        &mut self,
        name: String,
        password: &str,
        timeout_text: &str,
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
        let store = self.store_mut()?;
        let default_mode = store.settings().default_lock_mode;
        // Never persist plaintext secrets inside vault-db.vdb; keep them in the OS keyring.
        let id = store
            .add_profile(NewProfile {
                name,
                password,
                default_mode,
                auto_lock_secs,
                hint: None,
                cache_secret: false,
                kdf: KdfParams::default(),
            })
            .map_err(|e| e.to_string())?;
        if let Err(err) = store_profile_secret(&id, password) {
            let _ = store.remove_profile(&id);
            return Err(err.to_string());
        }
        store.save().map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_profile(id).map_err(|e| e.to_string())?;
        let _ = delete_profile_secret(id);
        store.save().map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn remove_record(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_record(id).map_err(|e| e.to_string())?;
        let _ = delete_recovery_key(id);
        store.save().map_err(|e| e.to_string())?;
        crate::relock::cancel_relock(&self.db_path, id);
        self.sync_agent();
        self.sync_presets();
        Ok(())
    }

    pub fn clear_all_records(&mut self) -> Result<usize, String> {
        let store = self.store_mut()?;
        let ids: Vec<String> = store.records().iter().map(|r| r.id.clone()).collect();
        let count = ids.len();
        for id in ids {
            let _ = store.remove_record(&id);
            let _ = delete_recovery_key(&id);
        }
        store.save().map_err(|e| e.to_string())?;
        crate::relock::clear_all_relocks(&self.db_path);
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

        let store = self.store_mut()?;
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
        store.save().map_err(|e| e.to_string())?;

        if let Ok(exe) = std::env::current_exe() {
            let _ = self.platform.set_autostart_agent(&exe, update.auto_lock);
        }
        self.sync_agent();
        self.sync_presets();
        Ok(())
    }

    pub fn export_backup_text(&self, password: &str) -> Result<String, String> {
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        let mut export_payload = store.payload().clone();
        // Pull OS-keyring secrets into the in-memory clone only so backups stay 100% portable.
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
        self.store_mut()?
            .replace_payload(payload)
            .map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn set_master_password(&mut self, password: &str) -> Result<(), String> {
        if password.is_empty() {
            return Err("Master Password cannot be empty.".to_owned());
        }
        let store = self.store_mut()?;
        store
            .set_master_password(password, KdfParams::default())
            .map_err(|e| e.to_string())
    }

    pub fn disable_master_password(&mut self) -> Result<(), String> {
        let store = self.store_mut()?;
        store
            .disable_master_password(true)
            .map_err(|e| e.to_string())
    }

    pub fn register_shell(&self) -> Result<(), String> {
        if vault_platform::adapter::is_portable_mode() {
            return Err("Shell integration is disabled in portable mode.".to_owned());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let cfg = IntegrationConfig::new(exe, None);
        self.platform
            .register_shell_integration(&cfg)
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
        let queue_has_items = !crate::relock::load_queue(&self.db_path).is_empty();
        let store_needs = self
            .store
            .as_ref()
            .is_some_and(VaultStore::needs_background_agent);
        crate::relock::notify_agent_state(queue_has_items || store_needs);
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

    pub fn prepare_resume_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
    ) -> Result<ResumeJob, String> {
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
        let resume_path = rec
            .resume_path
            .clone()
            .unwrap_or_else(|| vault_core::resume_sibling_path(&rec.original_path));
        Ok(ResumeJob {
            source_path: rec.original_path.clone(),
            resume_path,
            secret: Zeroizing::new(secret_text.to_owned()),
            use_recovery,
            hide_mode: rec.hide_mode,
            delete_protected: rec.delete_protected,
            progress: ProgressTracker::new(),
        })
    }

    pub fn prepare_rollback_job(
        &self,
        secret_text: &str,
        use_recovery: bool,
    ) -> Result<RollbackJob, String> {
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
        let resume_path = rec
            .resume_path
            .clone()
            .unwrap_or_else(|| vault_core::resume_sibling_path(&rec.original_path));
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
            let _ = store.save();
            self.sync_presets();
        }
    }

    pub fn all_are_vaults(paths: &[PathBuf]) -> bool {
        !paths.is_empty() && paths.iter().all(|p| is_vault_file(p))
    }

    pub fn preferred_unlock_auto_lock(&self) -> Option<u64> {
        let path = self.pending_unlock_path.as_ref()?;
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

            // When Master Password locks the DB, resolve profile names/keys via public presets + OS keyring.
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

    fn store_mut(&mut self) -> Result<&mut VaultStore, String> {
        self.store
            .as_mut()
            .ok_or_else(|| "Dashboard is locked.".to_owned())
    }
}

pub fn execute_lock_job(job: LockJob) -> Result<LockJobOutcome, String> {
    let platform = current_platform();
    let opts = LockOptions {
        password: &job.secret,
        mode: job.mode,
        create_recovery_key: job.create_recovery,
        kdf: KdfParams::default(),
        remove_source: true,
        chunk_size: vault_core::format::DEFAULT_CHUNK_SIZE,
        quick_header_bytes: job.quick_header_bytes,
    };

    if let Some(first) = job.paths.first() {
        if job.delete_protected && cfg!(target_os = "windows") && !platform.supports_ntfs_acl(first)
        {
            return Err(
                "Delete protection requires an NTFS drive (not supported on FAT32/exFAT)."
                    .to_owned(),
            );
        }
        if is_drive_root(first) && job.mode == LockMode::FullStream {
            return Err("Whole-drive locking requires Quick Vault or Shield Lock (Full AES needs 2x drive space).".to_owned());
        }
        if job.mode == LockMode::ShieldAcl
            && (is_drive_root(first) || (first.is_dir() && job.hide_mode != HideMode::Stealth))
            && !platform.supports_ntfs_acl(first)
        {
            return Err("Shield Lock on folders/drives requires an NTFS drive (use Quick Vault or Full AES here).".to_owned());
        }
    }
    if job.mode == LockMode::FullStream
        && (job.bundle_multi || job.paths.iter().any(|p| p.is_dir()))
    {
        preflight_disk_space(platform.as_ref(), &job.paths)?;
    }

    let mut last_recovery = None;
    let mut new_records = Vec::new();
    let skipped_note = if job.skipped_already_locked > 0 {
        format!(" (skipped {} already locked)", job.skipped_already_locked)
    } else {
        String::new()
    };

    if job.bundle_multi && job.paths.len() > 1 {
        let refs: Vec<&Path> = job.paths.iter().map(PathBuf::as_path).collect();
        let parent = job.paths[0].parent().unwrap_or_else(|| Path::new("."));
        let vault_path = target_vault_path(
            platform.as_ref(),
            parent,
            "VaultBundle",
            job.hide_mode,
            job.obfuscate_name,
        )?;
        let bundle_opts = LockOptions {
            password: &job.secret,
            mode: LockMode::FullStream,
            create_recovery_key: job.create_recovery,
            kdf: KdfParams::default(),
            remove_source: true,
            chunk_size: vault_core::format::DEFAULT_CHUNK_SIZE,
            quick_header_bytes: job.quick_header_bytes,
        };
        let res = lock_bundle_with_progress(
            &refs,
            &vault_path,
            ItemKind::Bundle,
            &bundle_opts,
            Some(&job.progress),
        )
        .map_err(|e| e.to_string())?;
        apply_hide_mode(platform.as_ref(), &res.vault_path, job.hide_mode);
        if job.delete_protected {
            let _ = platform.set_delete_protected(&res.vault_path, true);
        }
        let item_rk = res.recovery_key.clone();
        last_recovery = res.recovery_key;
        new_records.push((
            NewRecord {
                display_name: "VaultBundle".to_owned(),
                item_kind: ItemKind::Bundle,
                lock_mode: LockMode::FullStream,
                original_path: parent.to_path_buf(),
                vault_path: res.vault_path,
                profile_id: job.profile_id,
                auto_lock_secs: job.auto_lock_secs,
                hide_mode: job.hide_mode,
                obfuscate_name: job.obfuscate_name,
                create_recovery: job.create_recovery,
                delete_protected: job.delete_protected,
                resume_path: None,
            },
            item_rk,
        ));
        let first_vault_path = new_records.first().map(|(r, _)| r.vault_path.clone());
        return Ok(LockJobOutcome {
            message: format!("Locked all selected items into one container{skipped_note}."),
            recovery_key: last_recovery,
            new_records,
            first_vault_path,
            is_paused: false,
        });
    }

    let count = job.paths.len();
    for src in job.paths {
        let drive_mode = is_drive_root(&src);
        let parent = if drive_mode {
            src.as_path()
        } else {
            src.parent().unwrap_or_else(|| Path::new("."))
        };
        let stem = if drive_mode {
            "Drive".to_owned()
        } else {
            src.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("locked_item")
                .to_owned()
        };
        let display_name = if drive_mode {
            format!("Drive ({})", src.display())
        } else {
            stem.clone()
        };
        let is_dir = src.is_dir();
        let kind = if drive_mode {
            ItemKind::Bundle
        } else if is_dir {
            ItemKind::Directory
        } else {
            ItemKind::File
        };
        let vault_path = target_vault_path(
            platform.as_ref(),
            parent,
            &stem,
            job.hide_mode,
            job.obfuscate_name,
        )?;

        let (res, record_vault_path) = if drive_mode {
            let (lock_res, subdirs) =
                lock_drive_in_place(&src, &vault_path, &opts, Some(&job.progress))
                    .map_err(|e| e.to_string())?;
            if platform.supports_ntfs_acl(&src) {
                for sub in &subdirs {
                    let _ = platform.set_folder_sealed_lock(sub, true);
                }
            }
            let vp = lock_res.vault_path.clone();
            (lock_res, vp)
        } else if is_dir && job.hide_mode == HideMode::Stealth {
            let sealed = lock_sealed_path(&src, &vault_path, &opts, Some(&job.progress))
                .map_err(|e| e.to_string())?;
            let lr = protect_sealed_output(platform.as_ref(), sealed);
            let vp = lr.vault_path.clone();
            (lr, vp)
        } else if is_dir && matches!(job.mode, LockMode::ShieldAcl | LockMode::QuickHeader) {
            let lock_res = lock_folder_in_place(&src, &opts, Some(&job.progress))
                .map_err(|e| e.to_string())?;
            if platform.supports_ntfs_acl(&src) {
                platform
                    .set_folder_sealed_lock(&src, true)
                    .map_err(|e| e.to_string())?;
            }
            (lock_res, src.clone())
        } else if is_dir {
            let lock_res = lock_bundle_with_progress(
                &[src.as_path()],
                &vault_path,
                ItemKind::Directory,
                &opts,
                Some(&job.progress),
            )
            .map_err(|e| e.to_string())?;
            let vp = lock_res.vault_path.clone();
            (lock_res, vp)
        } else if job.mode == LockMode::ShieldAcl {
            let lock_res =
                lock_shield_file_in_place(&src, &vault_path, &opts).map_err(|e| e.to_string())?;
            let vp = lock_res.vault_path.clone();
            (lock_res, vp)
        } else if job.mode == LockMode::FullStream {
            match vault_core::inplace_full::lock_file_in_place(
                &src,
                &vault_path,
                &opts,
                Some(&job.progress),
            ) {
                Ok(lock_res) => {
                    let vp = lock_res.vault_path.clone();
                    (lock_res, vp)
                }
                Err(vault_core::VaultError::Paused {
                    resume_path,
                    completed_chunks,
                    total_chunks,
                }) => {
                    let _ = platform.set_hidden_flags(&src, true, true);
                    let _ = platform.set_hidden_flags(&resume_path, true, true);
                    if job.delete_protected {
                        let _ = platform.set_delete_protected(&src, true);
                        let _ = platform.set_delete_protected(&resume_path, true);
                    }
                    new_records.push((
                        NewRecord {
                            display_name,
                            item_kind: kind,
                            lock_mode: job.mode,
                            original_path: src,
                            vault_path,
                            profile_id: job.profile_id.clone(),
                            auto_lock_secs: job.auto_lock_secs,
                            hide_mode: job.hide_mode,
                            obfuscate_name: job.obfuscate_name,
                            create_recovery: job.create_recovery,
                            delete_protected: job.delete_protected,
                            resume_path: Some(resume_path),
                        },
                        None,
                    ));
                    return Ok(LockJobOutcome {
                        message: format!(
                            "Paused & saved ({completed_chunks}/{total_chunks} chunks). Resume anytime from Dashboard."
                        ),
                        recovery_key: None,
                        new_records,
                        first_vault_path: None,
                        is_paused: true,
                    });
                }
                Err(err) => return Err(err.to_string()),
            }
        } else {
            let lock_res = lock_path(&src, &vault_path, &opts).map_err(|e| e.to_string())?;
            let vp = lock_res.vault_path.clone();
            (lock_res, vp)
        };

        apply_hide_mode(platform.as_ref(), &record_vault_path, job.hide_mode);
        if job.delete_protected {
            let _ = platform.set_delete_protected(&record_vault_path, true);
        }
        let item_rk = res.recovery_key.clone();
        last_recovery = res.recovery_key.or(last_recovery);
        new_records.push((
            NewRecord {
                display_name,
                item_kind: kind,
                lock_mode: job.mode,
                original_path: src,
                vault_path: record_vault_path,
                profile_id: job.profile_id.clone(),
                auto_lock_secs: job.auto_lock_secs,
                hide_mode: job.hide_mode,
                obfuscate_name: job.obfuscate_name,
                create_recovery: job.create_recovery,
                delete_protected: job.delete_protected,
                resume_path: None,
            },
            item_rk,
        ));
    }

    let first_vault_path = new_records.first().map(|(r, _)| r.vault_path.clone());
    Ok(LockJobOutcome {
        message: format!("Locked {count} item(s){skipped_note}."),
        recovery_key: last_recovery,
        new_records,
        first_vault_path,
        is_paused: false,
    })
}

pub fn execute_resume_job(job: ResumeJob) -> Result<LockJobOutcome, String> {
    let platform = current_platform();
    let _ = platform.set_delete_protected(&job.source_path, false);
    let _ = platform.set_delete_protected(&job.resume_path, false);
    let _ = platform.set_hidden_flags(&job.source_path, false, false);
    let _ = platform.set_hidden_flags(&job.resume_path, false, false);

    let secret = if job.use_recovery {
        UnlockSecret::RecoveryKey(&job.secret)
    } else {
        UnlockSecret::Password(&job.secret)
    };

    match vault_core::resume_lock_file(
        &job.source_path,
        &job.resume_path,
        secret,
        Some(&job.progress),
    ) {
        Ok(res) => {
            apply_hide_mode(platform.as_ref(), &res.vault_path, job.hide_mode);
            if job.delete_protected {
                let _ = platform.set_delete_protected(&res.vault_path, true);
            }
            let vp = res.vault_path.clone();
            let stem = job
                .source_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("resumed_item")
                .to_owned();
            Ok(LockJobOutcome {
                message: format!("Resumed and locked {}.", vp.display()),
                recovery_key: None,
                new_records: vec![(
                    NewRecord {
                        display_name: stem,
                        item_kind: ItemKind::File,
                        lock_mode: LockMode::FullStream,
                        original_path: job.source_path,
                        vault_path: vp.clone(),
                        profile_id: None,
                        auto_lock_secs: None,
                        hide_mode: job.hide_mode,
                        obfuscate_name: false,
                        create_recovery: true,
                        delete_protected: job.delete_protected,
                        resume_path: None,
                    },
                    None,
                )],
                first_vault_path: Some(vp),
                is_paused: false,
            })
        }
        Err(vault_core::VaultError::Paused {
            resume_path,
            completed_chunks,
            total_chunks,
        }) => {
            let _ = platform.set_hidden_flags(&job.source_path, true, true);
            let _ = platform.set_hidden_flags(&resume_path, true, true);
            if job.delete_protected {
                let _ = platform.set_delete_protected(&job.source_path, true);
                let _ = platform.set_delete_protected(&resume_path, true);
            }
            Ok(LockJobOutcome {
                message: format!("Paused & saved ({completed_chunks}/{total_chunks} chunks)."),
                recovery_key: None,
                new_records: Vec::new(),
                first_vault_path: None,
                is_paused: true,
            })
        }
        Err(err) => {
            // Re-protect paused artifacts if password was wrong or user cancelled mid-resume.
            if job.resume_path.exists() {
                let _ = platform.set_hidden_flags(&job.source_path, true, true);
                let _ = platform.set_hidden_flags(&job.resume_path, true, true);
            }
            Err(err.to_string())
        }
    }
}

pub fn execute_rollback_job(job: RollbackJob) -> Result<String, String> {
    let platform = current_platform();
    let _ = platform.set_delete_protected(&job.source_path, false);
    let _ = platform.set_delete_protected(&job.resume_path, false);
    let _ = platform.set_hidden_flags(&job.source_path, false, false);
    let _ = platform.set_hidden_flags(&job.resume_path, false, false);

    let secret = if job.use_recovery {
        UnlockSecret::RecoveryKey(&job.secret)
    } else {
        UnlockSecret::Password(&job.secret)
    };
    if let Err(err) = vault_core::rollback_resumed_lock(&job.source_path, &job.resume_path, secret)
    {
        let _ = platform.set_hidden_flags(&job.source_path, true, true);
        let _ = platform.set_hidden_flags(&job.resume_path, true, true);
        return Err(err.to_string());
    }
    Ok(format!("Rolled back to {}", job.source_path.display()))
}

pub fn execute_unlock_job(job: UnlockJob) -> Result<UnlockJobOutcome, String> {
    let platform = current_platform();
    let _ = platform.set_delete_protected(&job.vault_path, false);
    let _ = platform.set_hidden_flags(&job.vault_path, false, false);
    let dest_dir = unlock_destination(&job.vault_path);

    let make_secret = || -> UnlockSecret<'_> {
        if job.use_recovery {
            UnlockSecret::RecoveryKey(&job.secret)
        } else {
            UnlockSecret::Password(&job.secret)
        }
    };

    let (unlocked, lock_mode) = if is_locked_folder(&job.vault_path)
        || job
            .vault_path
            .file_name()
            .is_some_and(|n| n == vault_core::format::FOLDER_META_FILE)
    {
        let folder = if job.vault_path.is_dir() {
            job.vault_path.clone()
        } else {
            job.vault_path.parent().unwrap_or(&dest_dir).to_path_buf()
        };
        let _ = platform.set_delete_protected(&folder, false);
        let _ = platform.set_folder_sealed_lock(&folder, false);
        let _ = platform.set_hidden_flags(&folder, false, false);
        match unlock_folder_in_place(&folder, make_secret(), Some(&job.progress)) {
            Ok(res) => (res, LockMode::QuickHeader),
            Err(err) => {
                if platform.supports_ntfs_acl(&folder) {
                    let _ = platform.set_folder_sealed_lock(&folder, true);
                }
                return Err(err.to_string());
            }
        }
    } else if is_shield_footer(&job.vault_path) {
        let res = unlock_vault_with_progress(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        )
        .map_err(|e| e.to_string())?;
        (res, LockMode::ShieldAcl)
    } else if is_sealed_stub(&job.vault_path) {
        if let Ok(subdirs) = peek_in_place_drive_subdirs(&job.vault_path, make_secret())
            && !subdirs.is_empty()
        {
            for sub in &subdirs {
                let _ = platform.set_folder_sealed_lock(sub, false);
            }
            match unlock_drive_in_place(&job.vault_path, make_secret(), Some(&job.progress)) {
                Ok(res) => (res, LockMode::QuickHeader),
                Err(err) => {
                    if platform.supports_ntfs_acl(&job.vault_path) {
                        for sub in &subdirs {
                            let _ = platform.set_folder_sealed_lock(sub, true);
                        }
                    }
                    return Err(err.to_string());
                }
            }
        } else if let Ok(res) =
            unlock_drive_in_place(&job.vault_path, make_secret(), Some(&job.progress))
        {
            (res, LockMode::QuickHeader)
        } else {
            let storage_dir = peek_sealed_storage_dir(&job.vault_path, make_secret())
                .map_err(|e| e.to_string())?;
            let _ = platform.set_access_denied(&storage_dir, false);
            let _ = platform.set_hidden_flags(&storage_dir, false, false);
            let res = unlock_sealed_path(
                &job.vault_path,
                &dest_dir,
                make_secret(),
                Some(&job.progress),
            )
            .map_err(|e| e.to_string())?;
            (res, LockMode::QuickHeader)
        }
    } else if vault_core::inplace_full::is_full_in_place_footer(&job.vault_path) {
        let res = vault_core::inplace_full::unlock_file_in_place(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        )
        .map_err(|e| e.to_string())?;
        (res, LockMode::FullStream)
    } else {
        let res = unlock_vault_with_progress(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        )
        .map_err(|e| e.to_string())?;
        (res, LockMode::FullStream)
    };

    let relock_password = (!job.use_recovery).then(|| job.secret.clone());
    Ok(UnlockJobOutcome {
        message: format!("Unlocked to {}", unlocked.restored_path.display()),
        vault_path: job.vault_path,
        restored_path: unlocked.restored_path,
        auto_lock_secs: job.auto_lock_secs,
        relock_password,
        display_name: unlocked.metadata.original_name,
        item_kind: unlocked.metadata.item_kind,
        lock_mode,
    })
}

fn preflight_disk_space(platform: &dyn PlatformAdapter, paths: &[PathBuf]) -> Result<(), String> {
    let Some(first) = paths.first() else {
        return Ok(());
    };
    let Some(avail) = platform.available_disk_space(first) else {
        return Ok(());
    };
    let needed: u64 = paths.iter().map(|p| path_size(p)).sum();
    if needed > avail {
        return Err(format!(
            "Not enough free space for Full AES (need ~{} MB, free ~{} MB). Try Quick Vault or Shield Lock.",
            needed / (1024 * 1024),
            avail / (1024 * 1024)
        ));
    }
    Ok(())
}

fn path_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| path_size(&e.path()))
        .fold(0u64, u64::saturating_add)
}

fn target_vault_path(
    platform: &dyn PlatformAdapter,
    parent: &Path,
    stem: &str,
    hide_mode: HideMode,
    obfuscate_name: bool,
) -> Result<PathBuf, String> {
    let dir = if hide_mode == HideMode::Stealth {
        let stealth_dir = parent.join(STEALTH_DIR_NAME);
        std::fs::create_dir_all(&stealth_dir).map_err(|e| e.to_string())?;
        let _ = platform.set_hidden_flags(&stealth_dir, true, true);
        stealth_dir
    } else {
        parent.to_path_buf()
    };

    let chosen_stem = if hide_mode == HideMode::Stealth || obfuscate_name {
        random_stem().map_err(|e| e.to_string())?
    } else {
        stem.to_owned()
    };
    Ok(unique_vault_path(&dir, &chosen_stem))
}

fn protect_sealed_output(
    platform: &dyn PlatformAdapter,
    sealed: SealedLockOutput,
) -> vault_core::LockResult {
    let _ = platform.set_hidden_flags(&sealed.stealth_root, true, true);
    let _ = platform.set_hidden_flags(&sealed.storage_dir, true, true);
    let _ = platform.set_access_denied(&sealed.storage_dir, true);
    sealed.lock_result
}

fn apply_hide_mode(platform: &dyn PlatformAdapter, path: &Path, hide_mode: HideMode) {
    match hide_mode {
        HideMode::None => {}
        HideMode::Hidden => {
            let _ = platform.set_hidden_flags(path, true, false);
        }
        HideMode::SuperHidden | HideMode::Stealth => {
            let _ = platform.set_hidden_flags(path, true, true);
        }
    }
}

fn unlock_destination(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some(STEALTH_DIR_NAME) {
        return parent.parent().unwrap_or(parent).to_path_buf();
    }
    parent.to_path_buf()
}

fn simple_path_hash(path: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path.to_string_lossy()
        .to_ascii_lowercase()
        .hash(&mut hasher);
    hasher.finish()
}

fn random_stem() -> vault_core::VaultResult<String> {
    let bytes = random_bytes::<6>()?;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn unique_vault_path(dir: &Path, stem: &str) -> PathBuf {
    let base = dir.join(format!("{stem}.{VAULT_EXTENSION}"));
    if !base.exists() {
        return base;
    }
    for n in 1..1000 {
        let candidate = dir.join(format!("{stem} ({n}).{VAULT_EXTENSION}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    base
}
