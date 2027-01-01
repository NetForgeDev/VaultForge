use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vault_core::crypto::{SALT_LEN, random_bytes};
use vault_core::{ItemKind, KdfParams, LockMode, VaultResult};
use zeroize::Zeroizing;

pub const DEFAULT_AUTO_LOCK_SECS: u64 = 300;
pub const DEFAULT_PANEL_AUTO_LOCK_SECS: u64 = 180;

#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordProfile {
    pub id: String,
    pub name: String,
    pub default_mode: LockMode,
    pub auto_lock_secs: Option<u64>,
    pub hint: Option<String>,
    pub verifier_salt: [u8; SALT_LEN],
    pub verifier_kdf: KdfParams,
    pub verifier_hash: [u8; 32],
    // Allowed on disk only inside a Master Password-encrypted database.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_zeroizing_string"
    )]
    pub cached_secret: Option<Zeroizing<String>>,
    pub created_at_unix: u64,
}

impl fmt::Debug for PasswordProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("default_mode", &self.default_mode)
            .field("auto_lock_secs", &self.auto_lock_secs)
            .field("has_cached_secret", &self.cached_secret.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemState {
    Locked,
    Unlocked,
    Paused,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HideMode {
    #[default]
    None,
    /// Marks container with OS hidden attribute (visible when "Show hidden items" is on).
    Hidden,
    /// Windows Hidden + System (hidden even when "Show hidden items" is on).
    SuperHidden,
    /// Moves container to a hidden same-drive folder with a randomized filename.
    Stealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemAvailability {
    Present,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRecord {
    pub id: String,
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
    pub original_path: PathBuf,
    pub vault_path: PathBuf,
    pub profile_id: Option<String>,
    pub state: ItemState,
    pub auto_lock_secs: Option<u64>,
    pub unlocked_at_unix: Option<u64>,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub hide_mode: HideMode,
    #[serde(default)]
    pub obfuscate_name: bool,
    #[serde(default = "default_true")]
    pub create_recovery: bool,
    #[serde(default)]
    pub reuse_recovery_key: bool,
    #[serde(default)]
    pub delete_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
}

impl VaultRecord {
    pub fn check_availability(&self) -> ItemAvailability {
        let ok = match self.state {
            ItemState::Locked => self.vault_path.exists(),
            ItemState::Unlocked => self.original_path.exists(),
            ItemState::Paused => {
                self.original_path.exists() && self.resume_path.as_ref().is_some_and(|p| p.exists())
            }
        };
        if ok {
            ItemAvailability::Present
        } else {
            ItemAvailability::Missing
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub auto_lock_enabled: bool,
    pub default_auto_lock_secs: u64,
    pub lock_on_session_lock: bool,
    pub lock_on_sleep: bool,
    pub default_lock_mode: LockMode,
    pub default_create_recovery_key: bool,
    pub panel_auto_lock_secs: u64,
    #[serde(default)]
    pub default_hide_mode: HideMode,
    #[serde(default = "default_true")]
    pub check_updates_on_startup: bool,
    #[serde(default)]
    pub obfuscate_vault_names: bool,
    #[serde(default = "default_quick_header_mb")]
    pub quick_header_mb: u64,
    #[serde(default)]
    pub auto_close_after_action: bool,
    #[serde(default)]
    pub default_delete_protection: bool,
    #[serde(default)]
    pub clear_recent_on_lock: bool,
    #[serde(default)]
    pub lock_on_close: bool,
    #[serde(default)]
    pub theme_index: u8,
    #[serde(default = "default_true")]
    pub default_reuse_recovery_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile_id: Option<String>,
    #[serde(default)]
    pub include_prereleases: bool,
}

fn default_true() -> bool {
    true
}

fn default_quick_header_mb() -> u64 {
    4
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_lock_enabled: false,
            default_auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            lock_on_session_lock: true,
            lock_on_sleep: true,
            default_lock_mode: LockMode::FullStream,
            default_create_recovery_key: true,
            panel_auto_lock_secs: DEFAULT_PANEL_AUTO_LOCK_SECS,
            default_hide_mode: HideMode::None,
            check_updates_on_startup: true,
            obfuscate_vault_names: false,
            quick_header_mb: 4,
            auto_close_after_action: false,
            default_delete_protection: false,
            clear_recent_on_lock: false,
            lock_on_close: false,
            theme_index: 0,
            default_reuse_recovery_key: true,
            default_profile_id: None,
            include_prereleases: false,
        }
    }
}

impl AppSettings {
    pub fn effective_auto_lock_secs(&self, record: &VaultRecord) -> Option<u64> {
        match record.auto_lock_secs {
            Some(0) => None,
            Some(secs) => Some(secs),
            None if self.auto_lock_enabled && self.default_auto_lock_secs > 0 => {
                Some(self.default_auto_lock_secs)
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(auto_lock_secs: Option<u64>) -> VaultRecord {
        VaultRecord {
            id: "1".to_owned(),
            display_name: "a".to_owned(),
            item_kind: ItemKind::File,
            lock_mode: LockMode::FullStream,
            original_path: PathBuf::from("a"),
            vault_path: PathBuf::from("a.vfg"),
            profile_id: None,
            state: ItemState::Unlocked,
            auto_lock_secs,
            unlocked_at_unix: None,
            updated_at_unix: 0,
            hide_mode: HideMode::None,
            obfuscate_name: false,
            create_recovery: true,
            delete_protected: false,
            resume_path: None,
            password_hint: None,
            reuse_recovery_key: false,
        }
    }

    #[test]
    fn effective_auto_lock_respects_per_item_overrides() {
        let mut settings = AppSettings::default();
        assert_eq!(
            settings.effective_auto_lock_secs(&sample_record(None)),
            None
        );
        assert_eq!(
            settings.effective_auto_lock_secs(&sample_record(Some(45))),
            Some(45)
        );

        settings.auto_lock_enabled = true;
        assert_eq!(
            settings.effective_auto_lock_secs(&sample_record(None)),
            Some(DEFAULT_AUTO_LOCK_SECS)
        );
        assert_eq!(
            settings.effective_auto_lock_secs(&sample_record(Some(0))),
            None
        );
        assert_eq!(
            settings.effective_auto_lock_secs(&sample_record(Some(90))),
            Some(90)
        );
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbPayload {
    pub settings: AppSettings,
    pub profiles: Vec<PasswordProfile>,
    pub records: Vec<VaultRecord>,
}

pub fn new_id() -> VaultResult<String> {
    Ok(vault_core::crypto::hex_encode(&random_bytes::<16>()?))
}

pub fn unix_now() -> u64 {
    vault_core::unix_now_secs()
}

mod opt_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        val: &Option<Zeroizing<String>>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(s) => ser.serialize_some(s.as_str()),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        let opt = Option::<String>::deserialize(de)?;
        Ok(opt.map(Zeroizing::new))
    }
}
