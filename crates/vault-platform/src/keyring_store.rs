use keyring::{Entry, Error as KeyringError};
use zeroize::Zeroizing;

use crate::adapter::{PlatformError, PlatformResult};

const SERVICE_NAME: &str = "VaultForge";

pub fn store_profile_secret(profile_id: &str, secret: &str) -> PlatformResult<()> {
    let entry =
        Entry::new(SERVICE_NAME, profile_id).map_err(|e| PlatformError::Os(e.to_string()))?;
    entry.set_password(secret).map_err(|e| {
        PlatformError::Os(format!(
            "failed to save profile password to OS keyring: {e}"
        ))
    })
}

pub fn load_profile_secret(profile_id: &str) -> PlatformResult<Option<Zeroizing<String>>> {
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
