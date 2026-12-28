use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Key, KeyInit, Payload, consts::U12},
};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult};
use crate::format::{KdfParams, KeySlot, LockMode, slot_aad};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
pub const RECOVERY_KEY_BYTES: usize = 20;

pub const PASSWORD_SLOT_LABEL: &[u8] = b"dek-pw-v1";
pub const RECOVERY_SLOT_LABEL: &[u8] = b"dek-rc-v1";

pub fn random_bytes<const N: usize>() -> VaultResult<[u8; N]> {
    let mut buf = [0u8; N];
    // Call OS CSPRNG directly to avoid userspace RNG state reuse across fork().
    getrandom::fill(&mut buf).map_err(|e| VaultError::Rng(e.to_string()))?;
    Ok(buf)
}

pub fn derive_kek(
    secret: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(secret, salt, out.as_mut())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(out)
}

pub fn encrypt_bytes(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> VaultResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let gcm_nonce = Nonce::<U12>::from(*nonce);
    cipher
        .encrypt(
            &gcm_nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)
}

pub fn decrypt_bytes(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let gcm_nonce = Nonce::<U12>::from(*nonce);
    let plain = cipher
        .decrypt(
            &gcm_nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plain))
}

pub fn wrap_dek(
    dek: &[u8; KEY_LEN],
    secret: &[u8],
    label: &[u8],
    mode: LockMode,
    kdf: &KdfParams,
) -> VaultResult<KeySlot> {
    let salt: [u8; SALT_LEN] = random_bytes()?;
    let nonce: [u8; NONCE_LEN] = random_bytes()?;
    let kek = derive_kek(secret, &salt, kdf)?;
    let aad = slot_aad(label, mode, kdf, &salt);
    let wrapped_dek = encrypt_bytes(&kek, &nonce, dek, &aad)?;
    Ok(KeySlot {
        salt,
        nonce,
        wrapped_dek,
    })
}

pub fn unwrap_dek(
    slot: &KeySlot,
    secret: &[u8],
    label: &[u8],
    mode: LockMode,
    kdf: &KdfParams,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let kek = derive_kek(secret, &slot.salt, kdf)?;
    let aad = slot_aad(label, mode, kdf, &slot.salt);
    let plain = decrypt_bytes(&kek, &slot.nonce, &slot.wrapped_dek, &aad)?;
    let bytes: [u8; KEY_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(bytes))
}

pub fn derive_chunk_nonce(prefix: &[u8; 8], chunk_index: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(prefix);
    nonce[8..].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

pub fn generate_recovery_key() -> VaultResult<Zeroizing<String>> {
    let raw = Zeroizing::new(random_bytes::<RECOVERY_KEY_BYTES>()?);
    Ok(Zeroizing::new(format_recovery_key(raw.as_slice())))
}

pub fn parse_recovery_key(input: &str) -> VaultResult<Zeroizing<[u8; RECOVERY_KEY_BYTES]>> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() != RECOVERY_KEY_BYTES * 2 {
        return Err(VaultError::InvalidRecoveryKey);
    }

    let mut out = Zeroizing::new([0u8; RECOVERY_KEY_BYTES]);
    for (idx, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or(VaultError::InvalidRecoveryKey)?;
        let lo = hex_nibble(chunk[1]).ok_or(VaultError::InvalidRecoveryKey)?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_recovery_key(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2 + bytes.len() / 2);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            s.push('-');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn wrap_and_unwrap_dek_round_trip() -> VaultResult<()> {
        let dek = random_bytes::<KEY_LEN>()?;
        let slot = wrap_dek(
            &dek,
            b"correct-horse",
            PASSWORD_SLOT_LABEL,
            LockMode::FullStream,
            &fast_kdf(),
        )?;
        let recovered = unwrap_dek(
            &slot,
            b"correct-horse",
            PASSWORD_SLOT_LABEL,
            LockMode::FullStream,
            &fast_kdf(),
        )?;
        assert_eq!(*recovered, dek);
        Ok(())
    }

    #[test]
    fn unwrap_rejects_wrong_password_and_mode_swap() -> VaultResult<()> {
        let dek = random_bytes::<KEY_LEN>()?;
        let slot = wrap_dek(
            &dek,
            b"secret",
            PASSWORD_SLOT_LABEL,
            LockMode::FullStream,
            &fast_kdf(),
        )?;
        assert!(
            unwrap_dek(
                &slot,
                b"wrong",
                PASSWORD_SLOT_LABEL,
                LockMode::FullStream,
                &fast_kdf()
            )
            .is_err()
        );
        assert!(
            unwrap_dek(
                &slot,
                b"secret",
                PASSWORD_SLOT_LABEL,
                LockMode::QuickHeader,
                &fast_kdf()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn recovery_key_round_trip_ignores_case_and_dashes() -> VaultResult<()> {
        let key = generate_recovery_key()?;
        let normalized = key.to_lowercase().replace('-', " ");
        let parsed = parse_recovery_key(&normalized)?;
        assert_eq!(parsed.len(), RECOVERY_KEY_BYTES);
        assert!(parse_recovery_key("1234").is_err());
        Ok(())
    }
}
