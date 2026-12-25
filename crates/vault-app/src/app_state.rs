use std::path::{Path, PathBuf};
use std::process::Command;

use vault_core::crypto::random_bytes;
use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    ItemKind, KdfParams, LockMode, LockOptions, UnlockSecret, is_vault_file, lock_bundle,
    lock_path, unlock_vault,
};
use vault_db::{
    HideMode, ItemAvailability, ItemState, NewProfile, NewRecord, VaultRecord, VaultStore,
    export_backup_text, import_backup_text,
};
use vault_ipc::{EndpointKind, IpcRequest, endpoint_name, send_request};
use vault_platform::{IntegrationConfig, PlatformAdapter, current_platform};
use zeroize::Zeroizing;

const STEALTH_DIR_NAME: &str = ".vaultforge-data";

pub struct LockRequest<'a> {
    pub typed_password: &'a str,
    pub profile_index: usize,
    pub quick_mode: bool,
    pub create_recovery: bool,
    pub bundle_multi: bool,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
}

pub struct SettingsUpdate<'a> {
    pub auto_lock: bool,
    pub timeout_text: &'a str,
    pub quick_mode: bool,
    pub hide_mode: HideMode,
    pub obfuscate_names: bool,
    pub quick_header_mb_text: &'a str,
    pub check_updates: bool,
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

    pub fn lock_selected(
        &mut self,
        req: &LockRequest<'_>,
    ) -> Result<(String, Option<Zeroizing<String>>), String> {
        if self.pending_lock_paths.is_empty() {
            return Err("No items selected to lock.".to_owned());
        }

        let ResolvedLockSecret {
            secret,
            profile_id,
            auto_lock_secs,
        } = self.resolve_lock_secret(req.typed_password, req.profile_index)?;
        let mode = if req.quick_mode {
            LockMode::QuickHeader
        } else {
            LockMode::FullStream
        };
        let quick_mb = self
            .store
            .as_ref()
            .map(|s| s.settings().quick_header_mb)
            .unwrap_or(4)
            .clamp(1, 64);
        let opts = LockOptions {
            password: &secret,
            mode,
            create_recovery_key: req.create_recovery,
            kdf: KdfParams::default(),
            remove_source: true,
            chunk_size: vault_core::format::DEFAULT_CHUNK_SIZE,
            quick_header_bytes: quick_mb * 1024 * 1024,
        };

        let mut last_recovery = None;
        if req.bundle_multi && self.pending_lock_paths.len() > 1 {
            let refs: Vec<&Path> = self
                .pending_lock_paths
                .iter()
                .map(PathBuf::as_path)
                .collect();
            let first = &self.pending_lock_paths[0];
            let parent = first.parent().unwrap_or_else(|| Path::new("."));
            let vault_path =
                self.target_vault_path(parent, "VaultBundle", req.hide_mode, req.obfuscate_name)?;
            let res = lock_bundle(&refs, &vault_path, ItemKind::Bundle, &opts)
                .map_err(|e| e.to_string())?;
            self.apply_hide_mode(&res.vault_path, req.hide_mode);
            last_recovery = res.recovery_key;
            if let Some(store) = self.store.as_mut() {
                store
                    .add_record(NewRecord {
                        display_name: "VaultBundle".to_owned(),
                        item_kind: ItemKind::Bundle,
                        lock_mode: LockMode::FullStream,
                        original_path: parent.to_path_buf(),
                        vault_path: res.vault_path,
                        profile_id,
                        auto_lock_secs,
                    })
                    .map_err(|e| e.to_string())?;
                store.save().map_err(|e| e.to_string())?;
            }
            self.pending_lock_paths.clear();
            self.platform.notify_shell_changed();
            return Ok((
                "Locked all selected items into one container.".to_owned(),
                last_recovery,
            ));
        }

        let paths = std::mem::take(&mut self.pending_lock_paths);
        let count = paths.len();
        for src in paths {
            let parent = src.parent().unwrap_or_else(|| Path::new("."));
            let stem = src
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("locked_item")
                .to_owned();
            let kind = if src.is_dir() {
                ItemKind::Directory
            } else {
                ItemKind::File
            };
            let effective_mode = if kind == ItemKind::File {
                mode
            } else {
                LockMode::FullStream
            };
            let vault_path =
                self.target_vault_path(parent, &stem, req.hide_mode, req.obfuscate_name)?;
            let res = lock_path(&src, &vault_path, &opts).map_err(|e| e.to_string())?;
            self.apply_hide_mode(&res.vault_path, req.hide_mode);
            last_recovery = res.recovery_key.or(last_recovery);

            if let Some(store) = self.store.as_mut() {
                store
                    .add_record(NewRecord {
                        display_name: stem,
                        item_kind: kind,
                        lock_mode: effective_mode,
                        original_path: src,
                        vault_path: res.vault_path,
                        profile_id: profile_id.clone(),
                        auto_lock_secs,
                    })
                    .map_err(|e| e.to_string())?;
            }
        }

        if let Some(store) = self.store.as_mut() {
            store.save().map_err(|e| e.to_string())?;
        }
        self.platform.notify_shell_changed();
        Ok((format!("Locked {count} item(s)."), last_recovery))
    }

    pub fn unlock_current(
        &mut self,
        secret_text: &str,
        use_recovery: bool,
    ) -> Result<String, String> {
        let vault_path = self
            .pending_unlock_path
            .clone()
            .ok_or_else(|| "No container selected.".to_owned())?;
        let dest_dir = self.unlock_destination(&vault_path);
        let secret = if use_recovery {
            UnlockSecret::RecoveryKey(secret_text)
        } else {
            UnlockSecret::Password(secret_text)
        };
        let unlocked = unlock_vault(&vault_path, &dest_dir, secret).map_err(|e| e.to_string())?;

        if let Some(store) = self.store.as_mut() {
            let matching_id = store
                .records()
                .iter()
                .find(|r| r.vault_path == vault_path)
                .map(|r| r.id.clone());
            if let Some(id) = matching_id {
                let _ = store.set_record_state(&id, ItemState::Unlocked);
                let _ = store.save();
            }
        }
        self.sync_agent();
        Ok(format!("Unlocked to {}", unlocked.restored_path.display()))
    }

    pub fn add_profile(
        &mut self,
        name: String,
        password: &str,
        timeout_text: &str,
        cache_secret: bool,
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
        store
            .add_profile(NewProfile {
                name,
                password,
                default_mode,
                auto_lock_secs,
                hint: None,
                cache_secret,
                kdf: KdfParams::default(),
            })
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_profile(id).map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())
    }

    pub fn remove_record(&mut self, id: &str) -> Result<(), String> {
        let store = self.store_mut()?;
        store.remove_record(id).map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        self.sync_agent();
        Ok(())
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
        s.default_lock_mode = if update.quick_mode {
            LockMode::QuickHeader
        } else {
            LockMode::FullStream
        };
        s.default_hide_mode = update.hide_mode;
        s.obfuscate_vault_names = update.obfuscate_names;
        s.quick_header_mb = quick_mb;
        s.check_updates_on_startup = update.check_updates;
        store.save().map_err(|e| e.to_string())?;

        if let Some(agent_exe) = sibling_agent_exe() {
            let _ = self
                .platform
                .set_autostart_agent(&agent_exe, update.auto_lock);
        }
        self.sync_agent();
        Ok(())
    }

    pub fn export_backup_text(&self, password: &str) -> Result<String, String> {
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        export_backup_text(store.payload(), password, KdfParams::default())
            .map_err(|e| e.to_string())
    }

    pub fn import_backup_text(&mut self, text: &str, password: &str) -> Result<(), String> {
        let payload = import_backup_text(text, password).map_err(|e| e.to_string())?;
        self.store_mut()?
            .replace_payload(payload)
            .map_err(|e| e.to_string())
    }

    fn target_vault_path(
        &self,
        parent: &Path,
        stem: &str,
        hide_mode: HideMode,
        obfuscate_name: bool,
    ) -> Result<PathBuf, String> {
        let dir = if hide_mode == HideMode::Stealth {
            let stealth_dir = parent.join(STEALTH_DIR_NAME);
            std::fs::create_dir_all(&stealth_dir).map_err(|e| e.to_string())?;
            let _ = self.platform.set_hidden_flags(&stealth_dir, true, true);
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

    fn apply_hide_mode(&self, path: &Path, hide_mode: HideMode) {
        match hide_mode {
            HideMode::None => {}
            HideMode::Hidden => {
                let _ = self.platform.set_hidden_flags(path, true, false);
            }
            HideMode::SuperHidden | HideMode::Stealth => {
                let _ = self.platform.set_hidden_flags(path, true, true);
            }
        }
    }

    fn unlock_destination(&self, vault_path: &Path) -> PathBuf {
        let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
        if parent.file_name().and_then(|n| n.to_str()) == Some(STEALTH_DIR_NAME) {
            return parent.parent().unwrap_or(parent).to_path_buf();
        }
        parent.to_path_buf()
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
                && let Some(agent_exe) = sibling_agent_exe()
            {
                let _ = Command::new(agent_exe).spawn();
            }
        } else {
            let _ = send_request(&ep, &IpcRequest::AgentShutdown);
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
            } else if let Some(cached) = &profile.cached_secret {
                cached.clone()
            } else {
                return Err(
                    "This profile has no cached secret; type its password above.".to_owned(),
                );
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

fn sibling_agent_exe() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let dir = current.parent()?;
    let name = if cfg!(target_os = "windows") {
        "vault-agent.exe"
    } else {
        "vault-agent"
    };
    let candidate = dir.join(name);
    candidate.exists().then_some(candidate)
}
