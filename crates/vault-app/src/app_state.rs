use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use vault_core::crypto::random_bytes;
use vault_core::engine::unlock_vault_with_options;
use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    ItemKind, KdfParams, LockMode, LockOptions, ProgressTracker, SealedLockOutput, UnlockSecret,
    is_drive_root, is_sealed_stub, is_vault_file, lock_bundle, lock_drive_root, lock_path,
    lock_sealed_path, peek_sealed_storage_dir, unlock_sealed_path,
};
use vault_db::{
    HideMode, ItemAvailability, ItemState, NewProfile, NewRecord, PasswordProfile, VaultRecord,
    VaultStore, export_backup_text, import_backup_text,
};
use vault_ipc::{EndpointKind, IpcRequest, endpoint_name, send_request};
use vault_platform::{
    IntegrationConfig, PlatformAdapter, current_platform, delete_profile_secret,
    delete_recovery_key, load_profile_secret, load_recovery_key, store_profile_secret,
    store_recovery_key,
};
use zeroize::Zeroizing;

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
}

pub struct LockJobOutcome {
    pub message: String,
    pub recovery_key: Option<Zeroizing<String>>,
    pub new_records: Vec<(NewRecord, Option<Zeroizing<String>>)>,
    pub first_vault_path: Option<PathBuf>,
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
}

pub struct LastLockDefaults {
    pub profile_index: Option<usize>,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub auto_lock_secs: Option<u64>,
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

        Ok(Self {
            platform,
            db_path: paths.db_path,
            store,
            pending_lock_paths: Vec::new(),
            pending_unlock_path: None,
        })
    }

    pub fn needs_master_password(&self) -> bool {
        self.store.is_none()
    }

    pub fn unlock_master(&mut self, password: &str) -> Result<(), String> {
        let store =
            VaultStore::open_or_create(&self.db_path, Some(password)).map_err(|e| e.to_string())?;
        self.store = Some(store);
        Ok(())
    }

    pub fn prepare_lock_job(&self, req: &LockRequest<'_>) -> Result<LockJob, String> {
        if self.pending_lock_paths.is_empty() {
            return Err("No items selected to lock.".to_owned());
        }

        // Prevent accidental double-locking when multi-selecting mixed files and .vfg containers.
        let mut unlocked_paths = Vec::new();
        let mut skipped = 0usize;
        for p in &self.pending_lock_paths {
            if p.is_file() && is_vault_file(p) {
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
            .unwrap_or(4)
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
        })
    }

    pub fn commit_lock_outcome(&mut self, outcome: LockJobOutcome) {
        self.pending_lock_paths.clear();
        if let Some(store) = self.store.as_mut() {
            for (rec, recovery_key) in outcome.new_records {
                if let Ok(id) = store.upsert_record(rec) {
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
            let _ = store.save();
        }
        self.platform.notify_shell_changed();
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
        if let Some(store) = self.store.as_mut() {
            let matching_id = store
                .records()
                .iter()
                .find(|r| r.vault_path == outcome.vault_path)
                .map(|r| r.id.clone());
            if let Some(id) = matching_id {
                let _ = store.set_record_auto_lock(&id, outcome.auto_lock_secs);
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = store.save();
            }
        }
        self.platform.notify_shell_changed();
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
        store.save().map_err(|e| e.to_string())
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_profile(id).map_err(|e| e.to_string())?;
        let _ = delete_profile_secret(id);
        store.save().map_err(|e| e.to_string())
    }

    pub fn remove_record(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_record(id).map_err(|e| e.to_string())?;
        let _ = delete_recovery_key(id);
        store.save().map_err(|e| e.to_string())?;
        self.sync_agent();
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
        self.sync_agent();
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
            ItemState::Unlocked => &rec.original_path,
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
        store.save().map_err(|e| e.to_string())?;

        if let Ok(exe) = std::env::current_exe() {
            let _ = self.platform.set_autostart_agent(&exe, update.auto_lock);
        }
        self.sync_agent();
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
            .map_err(|e| e.to_string())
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
        let needs = self
            .store
            .as_ref()
            .is_some_and(VaultStore::needs_background_agent);
        let ep = endpoint_name(EndpointKind::Agent);
        if needs {
            if send_request(&ep, &IpcRequest::AgentReload).is_err()
                && let Ok(exe) = std::env::current_exe()
            {
                let _ = Command::new(exe).arg("--agent").spawn();
            }
        } else {
            let _ = send_request(&ep, &IpcRequest::AgentShutdown);
        }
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
        } else if rec.state == ItemState::Locked {
            "Locked"
        } else {
            "Unlocked"
        }
    }

    pub fn all_are_vaults(paths: &[PathBuf]) -> bool {
        !paths.is_empty() && paths.iter().all(|p| is_vault_file(p))
    }

    pub fn preferred_unlock_auto_lock(&self) -> Option<u64> {
        let path = self.pending_unlock_path.as_ref()?;
        let store = self.store.as_ref()?;
        store
            .records()
            .iter()
            .rev()
            .find(|r| &r.vault_path == path)
            .and_then(|r| r.auto_lock_secs)
    }

    pub fn preferred_lock_defaults(&self) -> Option<LastLockDefaults> {
        let first = self.pending_lock_paths.first()?;
        let store = self.store.as_ref()?;
        let rec = store
            .records()
            .iter()
            .rev()
            .find(|r| &r.original_path == first)?;
        let profile_index = rec
            .profile_id
            .as_deref()
            .and_then(|pid| store.profiles().iter().position(|p| p.id == pid))
            .map(|i| i + 1);
        Some(LastLockDefaults {
            profile_index,
            mode: rec.lock_mode,
            hide_mode: rec.hide_mode,
            obfuscate_name: rec.obfuscate_name,
            create_recovery: rec.create_recovery,
            auto_lock_secs: rec.auto_lock_secs,
        })
    }

    fn resolve_lock_secret(
        &self,
        typed_password: &str,
        profile_index: usize,
    ) -> Result<ResolvedLockSecret, String> {
        if profile_index > 0
            && let Some(store) = self.store.as_ref()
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

    if job.paths.iter().any(|p| is_drive_root(p)) && job.mode == LockMode::FullStream {
        return Err("Whole-drive locking requires Quick Vault or Shield Lock (Full AES needs 2x drive space).".to_owned());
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
        let res = lock_bundle(&refs, &vault_path, ItemKind::Bundle, &bundle_opts)
            .map_err(|e| e.to_string())?;
        apply_hide_mode(platform.as_ref(), &res.vault_path, job.hide_mode);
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
            },
            item_rk,
        ));
        let first_vault_path = new_records.first().map(|(r, _)| r.vault_path.clone());
        return Ok(LockJobOutcome {
            message: format!("Locked all selected items into one container{skipped_note}."),
            recovery_key: last_recovery,
            new_records,
            first_vault_path,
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

        let res = if drive_mode {
            let sealed = lock_drive_root(&src, &vault_path, &opts, Some(&job.progress))
                .map_err(|e| e.to_string())?;
            protect_sealed_output(platform.as_ref(), sealed)
        } else if job.mode == LockMode::ShieldAcl || (job.mode == LockMode::QuickHeader && is_dir) {
            let sealed = lock_sealed_path(&src, &vault_path, &opts, Some(&job.progress))
                .map_err(|e| e.to_string())?;
            protect_sealed_output(platform.as_ref(), sealed)
        } else if job.mode == LockMode::FullStream && !is_dir {
            vault_core::inplace_full::lock_file_in_place(
                &src,
                &vault_path,
                &opts,
                Some(&job.progress),
            )
            .map_err(|e| e.to_string())?
        } else {
            lock_path(&src, &vault_path, &opts).map_err(|e| e.to_string())?
        };

        apply_hide_mode(platform.as_ref(), &res.vault_path, job.hide_mode);
        let item_rk = res.recovery_key.clone();
        last_recovery = res.recovery_key.or(last_recovery);
        new_records.push((
            NewRecord {
                display_name,
                item_kind: kind,
                lock_mode: job.mode,
                original_path: src,
                vault_path: res.vault_path,
                profile_id: job.profile_id.clone(),
                auto_lock_secs: job.auto_lock_secs,
                hide_mode: job.hide_mode,
                obfuscate_name: job.obfuscate_name,
                create_recovery: job.create_recovery,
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
    })
}

pub fn execute_unlock_job(job: UnlockJob) -> Result<UnlockJobOutcome, String> {
    let platform = current_platform();
    let _ = platform.set_hidden_flags(&job.vault_path, false, false);
    let dest_dir = unlock_destination(&job.vault_path);
    let secret = if job.use_recovery {
        UnlockSecret::RecoveryKey(&job.secret)
    } else {
        UnlockSecret::Password(&job.secret)
    };

    let unlocked = if is_sealed_stub(&job.vault_path) {
        let storage_dir = peek_sealed_storage_dir(
            &job.vault_path,
            match secret {
                UnlockSecret::Password(s) => UnlockSecret::Password(s),
                UnlockSecret::RecoveryKey(s) => UnlockSecret::RecoveryKey(s),
            },
        )
        .map_err(|e| e.to_string())?;
        let _ = platform.set_access_denied(&storage_dir, false);
        let _ = platform.set_hidden_flags(&storage_dir, false, false);
        unlock_sealed_path(&job.vault_path, &dest_dir, secret, Some(&job.progress))
            .map_err(|e| e.to_string())?
    } else if vault_core::inplace_full::is_full_in_place_footer(&job.vault_path) {
        vault_core::inplace_full::unlock_file_in_place(
            &job.vault_path,
            &dest_dir,
            secret,
            true,
            Some(&job.progress),
        )
        .map_err(|e| e.to_string())?
    } else {
        unlock_vault_with_options(&job.vault_path, &dest_dir, secret, true)
            .map_err(|e| e.to_string())?
    };

    Ok(UnlockJobOutcome {
        message: format!("Unlocked to {}", unlocked.restored_path.display()),
        vault_path: job.vault_path,
        restored_path: unlocked.restored_path,
        auto_lock_secs: job.auto_lock_secs,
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
