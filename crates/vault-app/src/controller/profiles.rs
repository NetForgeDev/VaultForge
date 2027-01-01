use super::{AppController, save_store_locked};
use crate::pending_sync::{
    delete_profile_secret_local, load_profile_secret_local, store_profile_secret_local,
    with_state_lock,
};
use vault_core::{KdfParams, LockMode};
use vault_db::{NewProfile, PasswordProfile, VaultStore, export_backup_text, import_backup_text};

impl AppController {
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
        if let Err(err) = store_profile_secret_local(&db_path, &id, password) {
            let _ = store.remove_profile(&id);
            return Err(err);
        }
        if let Err(err) = save_store_locked(&db_path, store) {
            delete_profile_secret_local(&db_path, &id);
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
            store_profile_secret_local(&db_path, id, pw)?;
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

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        store.remove_profile(id).map_err(|e| e.to_string())?;
        delete_profile_secret_local(&db_path, id);
        save_store_locked(&db_path, store).map_err(|e| e.to_string())?;
        self.sync_presets();
        Ok(())
    }

    pub fn profile_secret_label(&self, profile: &PasswordProfile) -> &'static str {
        if load_profile_secret_local(&self.db_path, &profile.id).is_some() {
            "OS keyring"
        } else if profile.cached_secret.is_some() {
            "encrypted DB"
        } else {
            "prompt"
        }
    }

    pub fn export_backup_text(&self, password: &str) -> Result<String, String> {
        let store = self.store.as_ref().ok_or("Dashboard is locked.")?;
        let mut export_payload = store.payload().clone();
        for profile in &mut export_payload.profiles {
            if profile.cached_secret.is_none()
                && let Some(secret) = load_profile_secret_local(&self.db_path, &profile.id)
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
        let db_path = self.db_path.clone();
        let mut keyring_failed = Vec::new();
        for profile in &mut payload.profiles {
            if let Some(secret) = &profile.cached_secret {
                match store_profile_secret_local(&db_path, &profile.id, secret.as_str()) {
                    Ok(()) if !has_master => profile.cached_secret = None,
                    Ok(()) => {}
                    Err(err) if !has_master => {
                        keyring_failed.push(format!("{}: {err}", profile.name));
                    }
                    Err(_) => {}
                }
            }
        }
        if !keyring_failed.is_empty() {
            return Err(format!(
                "Could not store profile password(s) in OS keyring ({}). Enable a Master Password first to restore them into the encrypted DB.",
                keyring_failed.join(" | ")
            ));
        }
        let store = self.store_mut()?;
        with_state_lock(&db_path, || store.replace_payload(payload))?.map_err(|e| e.to_string())?;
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
        })?
        .map_err(|e| e.to_string())
    }

    pub fn disable_master_password(&mut self) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let store = self.store_mut()?;
        with_state_lock(&db_path, || store.disable_master_password(true))?
            .map_err(|e| e.to_string())
    }
}
