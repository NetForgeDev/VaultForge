use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::crypto::{
    KEY_LEN, NONCE_LEN, PASSWORD_SLOT_LABEL, RECOVERY_SLOT_LABEL, decrypt_bytes, encrypt_bytes,
    generate_recovery_key, parse_recovery_key, random_bytes, unwrap_dek, wrap_dek,
};
use crate::engine::UnlockSecret;
use crate::error::{VaultError, VaultResult};
use crate::format::{KdfParams, LockMode, PublicHeader};

pub(crate) struct HeaderBuildSpec<'a> {
    pub mode: LockMode,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub quick_header_bytes: u64,
    pub stream_nonce_prefix: [u8; 8],
    pub password: &'a str,
    pub create_recovery_key: bool,
}

pub(crate) fn seal_public_header<T, F>(
    dek: &[u8; KEY_LEN],
    spec: HeaderBuildSpec<'_>,
    meta_value: &T,
    aad_fn: F,
) -> VaultResult<(PublicHeader, Option<Zeroizing<String>>)>
where
    T: Serialize,
    F: FnOnce(&PublicHeader) -> Vec<u8>,
{
    let password_slot = wrap_dek(
        dek,
        spec.password.as_bytes(),
        PASSWORD_SLOT_LABEL,
        spec.mode,
        &spec.kdf,
    )?;
    let (recovery_slot, recovery_key) = if spec.create_recovery_key {
        let formatted = generate_recovery_key()?;
        let raw = parse_recovery_key(&formatted)?;
        let slot = wrap_dek(
            dek,
            raw.as_slice(),
            RECOVERY_SLOT_LABEL,
            spec.mode,
            &spec.kdf,
        )?;
        (Some(slot), Some(formatted))
    } else {
        (None, None)
    };

    let meta_nonce = random_bytes::<NONCE_LEN>()?;
    let meta_json = Zeroizing::new(serde_json::to_vec(meta_value)?);
    let mut header = PublicHeader {
        mode: spec.mode,
        kdf: spec.kdf,
        chunk_size: spec.chunk_size,
        quick_header_bytes: spec.quick_header_bytes,
        stream_nonce_prefix: spec.stream_nonce_prefix,
        password_slot,
        recovery_slot,
        meta_nonce,
        encrypted_meta: Vec::new(),
    };
    let aad = aad_fn(&header);
    header.encrypted_meta = encrypt_bytes(dek, &header.meta_nonce, &meta_json, &aad)?;
    Ok((header, recovery_key))
}

pub(crate) fn unlock_header_dek(
    header: &PublicHeader,
    secret: UnlockSecret<'_>,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    match secret {
        UnlockSecret::Password(pw) => unwrap_dek(
            &header.password_slot,
            pw.as_bytes(),
            PASSWORD_SLOT_LABEL,
            header.mode,
            &header.kdf,
        ),
        UnlockSecret::RecoveryKey(rk) => {
            let slot = header
                .recovery_slot
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            let raw = parse_recovery_key(rk)?;
            unwrap_dek(
                slot,
                raw.as_slice(),
                RECOVERY_SLOT_LABEL,
                header.mode,
                &header.kdf,
            )
        }
    }
}

pub(crate) fn decrypt_header_meta<T, F>(
    header: &PublicHeader,
    dek: &[u8; KEY_LEN],
    aad_fn: F,
) -> VaultResult<T>
where
    T: DeserializeOwned,
    F: FnOnce(&PublicHeader) -> Vec<u8>,
{
    let aad = aad_fn(header);
    let plain = decrypt_bytes(dek, &header.meta_nonce, &header.encrypted_meta, &aad)?;
    Ok(serde_json::from_slice(&plain)?)
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
