use std::sync::OnceLock;

use keyring_core::{Entry, Error as KeyringError};
use zeroize::Zeroizing;

use crate::adapter::{PlatformError, PlatformResult};

const SERVICE_NAME: &str = "VaultForge";

fn ensure_store() -> PlatformResult<()> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let res = INIT.get_or_init(|| {
        #[cfg(target_os = "windows")]
        {
            let store = windows_native_keyring_store::Store::new().map_err(|e| e.to_string())?;
            keyring_core::set_default_store(store);
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let store =
                apple_native_keyring_store::keychain::Store::new().map_err(|e| e.to_string())?;
            keyring_core::set_default_store(store);
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let store =
                zbus_secret_service_keyring_store::Store::new().map_err(|e| e.to_string())?;
            keyring_core::set_default_store(store);
            Ok(())
        }
    });
    res.clone().map_err(PlatformError::Os)
}

pub fn store_profile_secret(profile_id: &str, secret: &str) -> PlatformResult<()> {
    ensure_store()?;
    let entry =
        Entry::new(SERVICE_NAME, profile_id).map_err(|e| PlatformError::Os(e.to_string()))?;
    entry.set_password(secret).map_err(|e| {
        PlatformError::Os(format!(
            "failed to save profile password to OS keyring: {e}"
        ))
    })
}

pub fn load_profile_secret(profile_id: &str) -> PlatformResult<Option<Zeroizing<String>>> {
    ensure_store()?;
    let entry =
        Entry::new(SERVICE_NAME, profile_id).map_err(|e| PlatformError::Os(e.to_string()))?;
    match entry.get_password() {
        Ok(pw) => Ok(Some(Zeroizing::new(pw))),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(e) => Err(PlatformError::Os(format!(
            "failed to read profile password from OS keyring: {e}"
        ))),
    }
}

pub fn delete_profile_secret(profile_id: &str) -> PlatformResult<()> {
    ensure_store()?;
    let entry =
        Entry::new(SERVICE_NAME, profile_id).map_err(|e| PlatformError::Os(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(e) => Err(PlatformError::Os(format!(
            "failed to delete profile password from OS keyring: {e}"
        ))),
    }
}

fn recovery_account(record_id: &str) -> String {
    format!("recovery:{record_id}")
}

pub fn store_recovery_key(record_id: &str, key: &str) -> PlatformResult<()> {
    store_profile_secret(&recovery_account(record_id), key)
}

pub fn load_recovery_key(record_id: &str) -> PlatformResult<Option<Zeroizing<String>>> {
    load_profile_secret(&recovery_account(record_id))
}

pub fn delete_recovery_key(record_id: &str) -> PlatformResult<()> {
    delete_profile_secret(&recovery_account(record_id))
}

fn relock_account(record_id: &str) -> String {
    format!("relock:{record_id}")
}

pub fn store_relock_spec(record_id: &str, json: &str) -> PlatformResult<()> {
    store_profile_secret(&relock_account(record_id), json)
}

pub fn load_relock_spec(record_id: &str) -> PlatformResult<Option<Zeroizing<String>>> {
    load_profile_secret(&relock_account(record_id))
}

pub fn delete_relock_spec(record_id: &str) -> PlatformResult<()> {
    delete_profile_secret(&relock_account(record_id))
}

fn pending_sync_account(event_id: &str) -> String {
    format!("pending:{event_id}")
}

pub fn store_pending_sync(event_id: &str, json: &str) -> PlatformResult<()> {
    store_profile_secret(&pending_sync_account(event_id), json)
}

pub fn load_pending_sync(event_id: &str) -> PlatformResult<Option<Zeroizing<String>>> {
    load_profile_secret(&pending_sync_account(event_id))
}

pub fn delete_pending_sync(event_id: &str) -> PlatformResult<()> {
    delete_profile_secret(&pending_sync_account(event_id))
}

const QUEUE_KEY_ACCOUNT: &str = "queue-key";

/// Returns a persistent 32-byte key stored in the OS keyring for encrypting local queue files
/// so large JSON payloads never hit credential-store size limits (e.g. 2,560 bytes on Windows).
pub fn load_or_create_queue_key() -> PlatformResult<Zeroizing<[u8; 32]>> {
    if let Some(hex) = load_profile_secret(QUEUE_KEY_ACCOUNT)?
        && let Some(bytes) = decode_hex_32(hex.as_str())
    {
        return Ok(Zeroizing::new(bytes));
    }
    let key =
        vault_core::crypto::random_bytes::<32>().map_err(|e| PlatformError::Os(e.to_string()))?;
    let hex = Zeroizing::new(vault_core::crypto::hex_encode(&key));
    store_profile_secret(QUEUE_KEY_ACCOUNT, hex.as_str())?;
    Ok(Zeroizing::new(key))
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}
