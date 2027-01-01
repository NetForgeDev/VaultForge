use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use std::collections::HashMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vault_core::crypto::{NONCE_LEN, decrypt_bytes, encrypt_bytes, hex_encode, random_bytes};
use vault_core::{ItemKind, LockMode};
use vault_db::{HideMode, NewRecord};
use vault_platform::{
    delete_pending_sync, delete_profile_secret, load_or_create_queue_key, load_pending_sync,
    load_profile_secret,
};
use zeroize::Zeroizing;

const LEGACY_PENDING_INDEX_FILE: &str = "pending-sync.json";
const PENDING_SYNC_ENC_FILE: &str = "pending-sync.enc";
const PENDING_AAD: &[u8] = b"VF-PENDING-SYNC-V1";
const PROFILE_SECRETS_ENC_FILE: &str = "profile-secrets.enc";
const PROFILE_SECRETS_AAD: &[u8] = b"VF-PROFILE-SECRETS-V1";
const STATE_LOCK_FILE: &str = ".vaultforge.lock";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecordData {
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
    pub original_path: PathBuf,
    pub vault_path: PathBuf,
    pub profile_id: Option<String>,
    pub auto_lock_secs: Option<u64>,
    pub hide_mode: HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    #[serde(default)]
    pub reuse_recovery_key: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_zeroizing_string"
    )]
    pub recovery_key: Option<Zeroizing<String>>,
    #[serde(default)]
    pub delete_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
}

impl PendingRecordData {
    pub fn from_new_record(rec: &NewRecord, recovery_key: Option<&Zeroizing<String>>) -> Self {
        Self {
            display_name: rec.display_name.clone(),
            item_kind: rec.item_kind,
            lock_mode: rec.lock_mode,
            original_path: rec.original_path.clone(),
            vault_path: rec.vault_path.clone(),
            profile_id: rec.profile_id.clone(),
            auto_lock_secs: rec.auto_lock_secs,
            hide_mode: rec.hide_mode,
            obfuscate_name: rec.obfuscate_name,
            create_recovery: rec.create_recovery,
            reuse_recovery_key: rec.reuse_recovery_key,
            recovery_key: recovery_key.cloned(),
            delete_protected: rec.delete_protected,
            resume_path: rec.resume_path.clone(),
            password_hint: rec.password_hint.clone(),
        }
    }

    pub fn into_parts(self) -> (NewRecord, Option<Zeroizing<String>>) {
        let rec = NewRecord {
            display_name: self.display_name,
            item_kind: self.item_kind,
            lock_mode: self.lock_mode,
            original_path: self.original_path,
            vault_path: self.vault_path,
            profile_id: self.profile_id,
            auto_lock_secs: self.auto_lock_secs,
            hide_mode: self.hide_mode,
            obfuscate_name: self.obfuscate_name,
            create_recovery: self.create_recovery,
            reuse_recovery_key: self.reuse_recovery_key,
            delete_protected: self.delete_protected,
            resume_path: self.resume_path,
            password_hint: self.password_hint,
        };
        (rec, self.recovery_key)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PendingSyncEvent {
    Locked(PendingRecordData),
    Unlocked {
        vault_path: PathBuf,
        restored_path: PathBuf,
        display_name: String,
        item_kind: ItemKind,
        lock_mode: LockMode,
        auto_lock_secs: Option<u64>,
        #[serde(default)]
        preserve_auto_lock: bool,
    },
}

/// Persists event payloads in an AES-256-GCM encrypted file keyed by the OS keyring
/// so large paths never hit OS credential-store blob size limits.
struct StateLockGuard(PathBuf);

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn with_state_lock<R, F: FnOnce() -> R>(db_path: &Path, f: F) -> Result<R, String> {
    let dir = queue_dir(db_path);
    let _ = fs::create_dir_all(&dir);
    let lock_path = dir.join(STATE_LOCK_FILE);
    let mut acquired = false;
    for _ in 0..100 {
        match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(_) => {
                acquired = true;
                break;
            }
            Err(_) => {
                // Reclaim stale lock files left behind by a crashed or force-killed process.
                if let Ok(meta) = fs::metadata(&lock_path)
                    && let Ok(modified) = meta.modified()
                    && modified
                        .elapsed()
                        .is_ok_and(|d| d > std::time::Duration::from_secs(10))
                {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
    }
    if !acquired {
        return Err(
            "Timed out waiting for VaultForge state lock (.vaultforge.lock). Please retry."
                .to_owned(),
        );
    }
    let _guard = StateLockGuard(lock_path);
    Ok(f())
}

pub fn enqueue_event(db_path: &Path, event: &PendingSyncEvent) {
    let _ = with_state_lock(db_path, || {
        let path = queue_dir(db_path).join(PENDING_SYNC_ENC_FILE);
        let mut events: Vec<PendingSyncEvent> =
            load_encrypted_json(&path, PENDING_AAD).unwrap_or_default();
        events.push(event.clone());
        let _ = save_encrypted_json(&path, PENDING_AAD, &events);
    });
}

pub fn has_pending_events(db_path: &Path) -> bool {
    let dir = queue_dir(db_path);
    dir.join(PENDING_SYNC_ENC_FILE).exists() || dir.join(LEGACY_PENDING_INDEX_FILE).exists()
}

pub fn drain_events(db_path: &Path) -> Vec<PendingSyncEvent> {
    with_state_lock(db_path, || {
        let dir = queue_dir(db_path);
        let enc_path = dir.join(PENDING_SYNC_ENC_FILE);
        let mut events: Vec<PendingSyncEvent> =
            load_encrypted_json(&enc_path, PENDING_AAD).unwrap_or_default();
        let _ = fs::remove_file(&enc_path);

        // Drain any legacy keyring-backed entries left by <= 1.7.0 installs.
        let legacy_index = dir.join(LEGACY_PENDING_INDEX_FILE);
        if let Ok(bytes) = fs::read(&legacy_index)
            && let Ok(ids) = serde_json::from_slice::<Vec<String>>(&bytes)
        {
            for id in ids {
                if let Ok(Some(raw)) = load_pending_sync(&id)
                    && let Ok(ev) = serde_json::from_str::<PendingSyncEvent>(raw.as_str())
                {
                    events.push(ev);
                }
                let _ = delete_pending_sync(&id);
            }
            let _ = fs::remove_file(&legacy_index);
        }
        events
    })
    .unwrap_or_default()
}

pub(crate) fn load_encrypted_json<T: DeserializeOwned>(path: &Path, aad: &[u8]) -> Option<T> {
    let blob = fs::read(path).ok()?;
    if blob.len() <= NONCE_LEN {
        return None;
    }
    let key = load_or_create_queue_key().ok()?;
    let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().ok()?;
    let plain = decrypt_bytes(&key, &nonce, &blob[NONCE_LEN..], aad).ok()?;
    serde_json::from_slice(&plain).ok()
}

pub(crate) fn save_encrypted_json<T: Serialize>(
    path: &Path,
    aad: &[u8],
    value: &T,
) -> Result<(), String> {
    let key = load_or_create_queue_key().map_err(|e| e.to_string())?;
    let json = Zeroizing::new(serde_json::to_vec(value).map_err(|e| e.to_string())?);
    let nonce = random_bytes::<NONCE_LEN>().map_err(|e| e.to_string())?;
    let ct = encrypt_bytes(&key, &nonce, &json, aad).map_err(|e| e.to_string())?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let suffix = random_bytes::<4>().map_err(|e| e.to_string())?;
    let tmp = path.with_extension(format!("{}.tmp", hex_encode(&suffix)));
    let res = (|| -> Result<(), String> {
        let mut file = File::create(&tmp).map_err(|e| e.to_string())?;
        file.write_all(&nonce).map_err(|e| e.to_string())?;
        file.write_all(&ct).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

#[derive(Serialize, Deserialize)]
struct StoredSecret(#[serde(with = "zeroizing_string")] Zeroizing<String>);

fn profile_secrets_path(db_path: &Path) -> PathBuf {
    queue_dir(db_path).join(PROFILE_SECRETS_ENC_FILE)
}

/// Encrypts profile secrets locally with `queue-key` (AES-256-GCM) so long passphrases
/// never hit OS credential-store size limits (e.g. 2,560 bytes on Windows).
pub(crate) fn store_profile_secret_local(
    db_path: &Path,
    profile_id: &str,
    secret: &str,
) -> Result<(), String> {
    with_state_lock(db_path, || -> Result<(), String> {
        let path = profile_secrets_path(db_path);
        let mut map: HashMap<String, StoredSecret> =
            load_encrypted_json(&path, PROFILE_SECRETS_AAD).unwrap_or_default();
        map.insert(
            profile_id.to_owned(),
            StoredSecret(Zeroizing::new(secret.to_owned())),
        );
        save_encrypted_json(&path, PROFILE_SECRETS_AAD, &map)
    })??;
    let _ = delete_profile_secret(profile_id);
    Ok(())
}

pub(crate) fn load_profile_secret_local(
    db_path: &Path,
    profile_id: &str,
) -> Option<Zeroizing<String>> {
    let map: HashMap<String, StoredSecret> =
        load_encrypted_json(&profile_secrets_path(db_path), PROFILE_SECRETS_AAD)
            .unwrap_or_default();
    if let Some(secret) = map.get(profile_id) {
        return Some(secret.0.clone());
    }
    // Backwards compatibility for profiles saved directly in the OS keyring by <= 1.9.7-rc.1.
    load_profile_secret(profile_id).ok().flatten()
}

pub(crate) fn delete_profile_secret_local(db_path: &Path, profile_id: &str) {
    let _ = with_state_lock(db_path, || {
        let path = profile_secrets_path(db_path);
        let mut map: HashMap<String, StoredSecret> =
            load_encrypted_json(&path, PROFILE_SECRETS_AAD).unwrap_or_default();
        if map.remove(profile_id).is_some() {
            if map.is_empty() {
                let _ = fs::remove_file(&path);
            } else {
                let _ = save_encrypted_json(&path, PROFILE_SECRETS_AAD, &map);
            }
        }
    });
    let _ = delete_profile_secret(profile_id);
}

pub(crate) fn queue_dir(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

pub(crate) mod zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
        Ok(Zeroizing::new(String::deserialize(de)?))
    }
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
        Ok(Option::<String>::deserialize(de)?.map(Zeroizing::new))
    }
}
