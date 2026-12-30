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
pub const RECOVERY_KEY_BYTES: usize = 15;
pub const LEGACY_RECOVERY_KEY_BYTES: usize = 20;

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
    params.validate()?;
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
    Ok(Zeroizing::new(encode_base32_crockford(raw.as_slice())))
}

/// Parses either a compact 24-char Crockford Base32 key (120-bit) or a legacy 40-char hex key (160-bit).
pub fn parse_recovery_key(input: &str) -> VaultResult<Zeroizing<Vec<u8>>> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() == 24 {
        return decode_base32_crockford(&clean);
    }
    if clean.len() == LEGACY_RECOVERY_KEY_BYTES * 2 {
        let mut out = Zeroizing::new(vec![0u8; LEGACY_RECOVERY_KEY_BYTES]);
        for (idx, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0]).ok_or(VaultError::InvalidRecoveryKey)?;
            let lo = hex_nibble(chunk[1]).ok_or(VaultError::InvalidRecoveryKey)?;
            out[idx] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    Err(VaultError::InvalidRecoveryKey)
}

fn encode_base32_crockford(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut raw = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            raw.push(ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        raw.push(ALPHABET[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    let mut grouped = String::with_capacity(raw.len() + raw.len() / 4);
    for (i, ch) in raw.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    grouped
}

fn decode_base32_crockford(clean: &str) -> VaultResult<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity((clean.len() * 5) / 8));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in clean.bytes() {
        let up = ch.to_ascii_uppercase();
        let val = match up {
            b'0' | b'O' => 0,
            b'1' | b'I' | b'L' => 1,
            b'2'..=b'9' => up - b'0',
            b'A'..=b'H' => up - b'A' + 10,
            b'J' | b'K' => up - b'J' + 18,
            b'M' | b'N' => up - b'M' + 20,
            b'P'..=b'T' => up - b'P' + 22,
            b'V'..=b'Z' => up - b'V' + 27,
            _ => return Err(VaultError::InvalidRecoveryKey),
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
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

pub fn decode_hex_array<const N: usize>(hex: &str) -> Option<Zeroizing<[u8; N]>> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; N]);
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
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
    fn recovery_key_round_trip_and_legacy_hex() -> VaultResult<()> {
        let key = generate_recovery_key()?;
        assert_eq!(key.len(), 29); // 24 Base32 chars + 5 dashes
        let normalized = key.to_lowercase().replace('-', " ");
        let parsed = parse_recovery_key(&normalized)?;
        assert_eq!(parsed.len(), RECOVERY_KEY_BYTES);

        // Legacy 160-bit (40 hex char) keys must keep unlocking old containers.
        let legacy = "A1B2-C3D4-E5F6-0718-293A-4B5C-6D7E-8F90-1234-5678";
        let legacy_parsed = parse_recovery_key(legacy)?;
        assert_eq!(legacy_parsed.len(), LEGACY_RECOVERY_KEY_BYTES);
        assert!(parse_recovery_key("1234").is_err());
        Ok(())
    }

    #[test]
    fn kdf_params_validation_rejects_dos_values() {
        assert!(KdfParams::default().validate().is_ok());
        assert!(fast_kdf().validate().is_ok());
        for bad in [
            KdfParams {
                m_cost_kib: 128,
                t_cost: 1,
                p_cost: 1,
            },
            KdfParams {
                m_cost_kib: u32::MAX,
                t_cost: 3,
                p_cost: 1,
            },
            KdfParams {
                m_cost_kib: 1024,
                t_cost: 0,
                p_cost: 1,
            },
            KdfParams {
                m_cost_kib: 1024,
                t_cost: 100,
                p_cost: 1,
            },
            KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 0,
            },
            KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 64,
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
