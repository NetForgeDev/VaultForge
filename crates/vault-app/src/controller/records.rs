use std::path::{Path, PathBuf};

use vault_core::crypto::generate_recovery_key;
use vault_core::format::VAULT_EXTENSION;
use vault_db::{ItemAvailability, ItemState, VaultRecord};
use vault_platform::{
    IntegrationConfig, delete_recovery_key, load_recovery_key, store_recovery_key,
};
use zeroize::Zeroizing;

use super::{AppController, save_store_locked};
use crate::job_types::SettingsUpdate;
use crate::relock::{cancel_relock, clear_all_relocks};

impl AppController {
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

    pub(super) fn find_saved_recovery_key_for_source(
        &self,
        src: &Path,
    ) -> Option<Zeroizing<String>> {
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
}
