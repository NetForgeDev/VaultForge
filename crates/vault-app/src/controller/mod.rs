mod jobs_prep;
mod profiles;
mod records;

pub use jobs_prep::UnlockAutoLockConsensus;

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vault_core::{inspect_resume, resume_sibling_path};
use vault_db::{HideMode, ItemState, NewRecord, VaultStore};
use vault_platform::{PlatformAdapter, current_platform, delete_recovery_key, store_recovery_key};
use zeroize::Zeroizing;

use crate::job_types::UnlockActionMode;
use crate::pending_sync::{PendingSyncEvent, drain_events, has_pending_events, with_state_lock};
use crate::presets::{PublicPresets, presets_dir_from_db};
use crate::relock::{load_queue, notify_agent_state};

pub struct AppController {
    platform: Box<dyn PlatformAdapter>,
    pub db_path: PathBuf,
    pub store: Option<VaultStore>,
    pub pending_lock_paths: Vec<PathBuf>,
    pending_lock_queue: VecDeque<Vec<PathBuf>>,
    lock_group_index: usize,
    lock_group_total: usize,
    pending_unlock_paths: Vec<PathBuf>,
    pub had_mixed_unlocks: bool,
    pub last_locked_vault_path: Option<PathBuf>,
    pub unlock_action_mode: UnlockActionMode,
    pub pending_paused_record_id: Option<String>,
    pub presets: PublicPresets,
    pub selected_record_ids: HashSet<String>,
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
        let presets = PublicPresets::load(&paths.config_dir);

        let mut ctrl = Self {
            platform,
            db_path: paths.db_path,
            store,
            pending_lock_paths: Vec::new(),
            pending_lock_queue: VecDeque::new(),
            lock_group_index: 0,
            lock_group_total: 0,
            pending_unlock_paths: Vec::new(),
            had_mixed_unlocks: false,
            last_locked_vault_path: None,
            unlock_action_mode: UnlockActionMode::Unlock,
            pending_paused_record_id: None,
            presets,
            selected_record_ids: HashSet::new(),
        };
        // Flush pending events before syncing presets so new records and RK hashes are preserved.
        ctrl.flush_pending_sync();
        ctrl.sync_presets();
        ctrl.scan_interrupted_journals();
        Ok(ctrl)
    }

    pub fn needs_master_password(&self) -> bool {
        self.store.is_none()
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
                    preserve_auto_lock,
                } => {
                    let found_id = store
                        .records()
                        .iter()
                        .find(|r| r.vault_path == vault_path || r.original_path == restored_path)
                        .map(|r| r.id.clone());
                    let effective_auto = if preserve_auto_lock {
                        None
                    } else {
                        auto_lock_secs
                    };
                    let target_id = found_id.or_else(|| {
                        store
                            .upsert_record(NewRecord {
                                display_name,
                                item_kind,
                                lock_mode,
                                original_path: restored_path,
                                vault_path,
                                profile_id: None,
                                auto_lock_secs: effective_auto,
                                hide_mode: HideMode::None,
                                obfuscate_name: false,
                                create_recovery: true,
                                reuse_recovery_key: false,
                                delete_protected: false,
                                resume_path: None,
                                password_hint: None,
                            })
                            .ok()
                    });
                    if let Some(id) = target_id {
                        if !preserve_auto_lock {
                            let _ = store.set_record_auto_lock(&id, auto_lock_secs);
                        }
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

    pub fn sync_agent(&self) {
        let queue_has_items = !load_queue(&self.db_path).is_empty();
        let store_needs = self
            .store
            .as_ref()
            .is_some_and(VaultStore::needs_background_agent);
        notify_agent_state(queue_has_items || store_needs);
    }

    #[cfg(test)]
    pub(crate) fn for_test(db_path: PathBuf) -> Result<Self, String> {
        let platform = current_platform();
        let store = Some(VaultStore::open_or_create(&db_path, None).map_err(|e| e.to_string())?);
        Ok(Self {
            platform,
            db_path,
            store,
            pending_lock_paths: Vec::new(),
            pending_lock_queue: VecDeque::new(),
            lock_group_index: 0,
            lock_group_total: 0,
            pending_unlock_paths: Vec::new(),
            had_mixed_unlocks: false,
            last_locked_vault_path: None,
            unlock_action_mode: UnlockActionMode::Unlock,
            pending_paused_record_id: None,
            presets: PublicPresets::default(),
            selected_record_ids: HashSet::new(),
        })
    }

    pub(super) fn active_settings(&self) -> &vault_db::AppSettings {
        self.store
            .as_ref()
            .map(|s| s.settings())
            .unwrap_or(&self.presets.settings)
    }

    pub(super) fn store_mut(&mut self) -> Result<&mut VaultStore, String> {
        self.store
            .as_mut()
            .ok_or_else(|| "Dashboard is locked.".to_owned())
    }
}

pub(super) fn sync_record_recovery(
    id: &str,
    create_recovery: bool,
    recovery_key: Option<Zeroizing<String>>,
) {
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

pub(super) fn resolve_effective_timeout(
    item_override: Option<u64>,
    profile_override: Option<u64>,
    settings: &vault_db::AppSettings,
) -> Option<u64> {
    match item_override.or(profile_override) {
        Some(0) => None,
        Some(secs) => Some(secs),
        None if settings.auto_lock_enabled && settings.default_auto_lock_secs > 0 => {
            Some(settings.default_auto_lock_secs)
        }
        None => None,
    }
}

pub(super) fn save_store_locked(db_path: &Path, store: &VaultStore) -> vault_db::DbResult<()> {
    with_state_lock(db_path, || store.save()).map_err(|err| {
        vault_db::DbError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, err))
    })?
}
