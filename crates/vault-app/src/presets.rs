use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vault_core::LockMode;
use vault_db::{AppSettings, HideMode, VaultStore};

const PRESETS_FILE_NAME: &str = "vault-presets.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicProfilePreset {
    pub id: String,
    pub name: String,
    pub auto_lock_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemLockPreset {
    pub profile_id: Option<String>,
    pub mode: LockMode,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub auto_lock_secs: Option<u64>,
    #[serde(default)]
    pub delete_protected: bool,
}

/// Non-sensitive settings and SHA-256-keyed per-item defaults so right-click locking works
/// even when the Dashboard database is protected by a Master Password.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublicPresets {
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub profiles: Vec<PublicProfilePreset>,
    #[serde(default)]
    pub item_defaults_by_hash: HashMap<String, ItemLockPreset>,
}

impl PublicPresets {
    pub fn load(config_dir: &Path) -> Self {
        let path = config_dir.join(PRESETS_FILE_NAME);
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    pub fn save(&self, config_dir: &Path) {
        let _ = fs::create_dir_all(config_dir);
        let path = config_dir.join(PRESETS_FILE_NAME);
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            let _ = fs::write(path, json);
        }
    }

    pub fn sync_from_store(&mut self, store: &VaultStore, config_dir: &Path) {
        self.settings = store.settings().clone();
        self.profiles = store
            .profiles()
            .iter()
            .map(|p| PublicProfilePreset {
                id: p.id.clone(),
                name: p.name.clone(),
                auto_lock_secs: p.auto_lock_secs,
            })
            .collect();
        for rec in store.records() {
            let preset = ItemLockPreset {
                profile_id: rec.profile_id.clone(),
                mode: rec.lock_mode,
                hide_mode: rec.hide_mode,
                obfuscate_name: rec.obfuscate_name,
                create_recovery: rec.create_recovery,
                auto_lock_secs: rec.auto_lock_secs,
                delete_protected: rec.delete_protected,
            };
            self.item_defaults_by_hash
                .insert(hash_path(&rec.original_path), preset.clone());
            self.item_defaults_by_hash
                .insert(hash_path(&rec.vault_path), preset);
        }
        self.save(config_dir);
    }

    pub fn record_item_preset(
        &mut self,
        orig: &Path,
        vault: &Path,
        preset: ItemLockPreset,
        config_dir: &Path,
    ) {
        self.item_defaults_by_hash
            .insert(hash_path(orig), preset.clone());
        self.item_defaults_by_hash.insert(hash_path(vault), preset);
        self.save(config_dir);
    }

    pub fn find_for_path(&self, path: &Path) -> Option<&ItemLockPreset> {
        self.item_defaults_by_hash.get(&hash_path(path))
    }
}

pub fn presets_dir_from_db(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn hash_path(path: &Path) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let norm = path.to_string_lossy().to_ascii_lowercase();
    let digest = Sha256::digest(norm.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_path_is_deterministic_and_hides_plaintext() {
        let p = Path::new(r"C:\Users\Test\Secret.txt");
        let h = hash_path(p);
        assert_eq!(h.len(), 64);
        assert!(!h.contains("Secret"));
        assert_eq!(h, hash_path(Path::new(r"c:\users\test\secret.txt")));
    }
}
