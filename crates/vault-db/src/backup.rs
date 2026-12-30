use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use vault_core::KdfParams;
use vault_core::crypto::{
    NONCE_LEN, SALT_LEN, decrypt_bytes, derive_kek, encrypt_bytes, random_bytes,
};
use zeroize::Zeroizing;

use crate::error::{DbError, DbResult};
use crate::models::DbPayload;

pub const BACKUP_MAGIC: [u8; 8] = *b"VFBAK\0\0\x01";
pub const BACKUP_VERSION: u16 = 1;
pub const BACKUP_EXTENSION: &str = "vfbak";
pub const BACKUP_TEXT_PREFIX: &str = "VFBAK1:";
const MAX_BACKUP_BYTES: usize = 32 * 1024 * 1024;
const HEADER_LEN: usize = 8 + 2 + SALT_LEN + NONCE_LEN + 12 + 4;

pub fn export_backup_bytes(
    payload: &DbPayload,
    password: &str,
    kdf: KdfParams,
) -> DbResult<Vec<u8>> {
    if password.is_empty() {
        return Err(DbError::MasterPasswordRequired);
    }

    let json = Zeroizing::new(serde_json::to_vec(payload)?);
    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<NONCE_LEN>()?;
    let key = derive_kek(password.as_bytes(), &salt, &kdf)?;
    let aad = backup_aad(&salt, &kdf);
    let ct = encrypt_bytes(&key, &nonce, &json, &aad)?;
    let ct_len = u32::try_from(ct.len()).map_err(|_| DbError::InvalidFormat)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&BACKUP_MAGIC);
    out.extend_from_slice(&BACKUP_VERSION.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    out.extend_from_slice(&kdf.t_cost.to_le_bytes());
    out.extend_from_slice(&kdf.p_cost.to_le_bytes());
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn import_backup_bytes(data: &[u8], password: &str) -> DbResult<DbPayload> {
    if data.len() < HEADER_LEN || data.len() > MAX_BACKUP_BYTES {
        return Err(DbError::InvalidFormat);
    }
    if data[..8] != BACKUP_MAGIC {
        return Err(DbError::InvalidFormat);
    }
    let version = u16::from_le_bytes([data[8], data[9]]);
    if version != BACKUP_VERSION {
        return Err(DbError::UnsupportedVersion(version));
    }

    let mut cursor = 10;
    let salt: [u8; SALT_LEN] = data[cursor..cursor + SALT_LEN]
        .try_into()
        .map_err(|_| DbError::InvalidFormat)?;
    cursor += SALT_LEN;

    let nonce: [u8; NONCE_LEN] = data[cursor..cursor + NONCE_LEN]
        .try_into()
        .map_err(|_| DbError::InvalidFormat)?;
    cursor += NONCE_LEN;

    let kdf = KdfParams {
        m_cost_kib: read_u32_le(&data[cursor..cursor + 4])?,
        t_cost: read_u32_le(&data[cursor + 4..cursor + 8])?,
        p_cost: read_u32_le(&data[cursor + 8..cursor + 12])?,
    };
    kdf.validate()?;
    cursor += 12;

    let ct_len = read_u32_le(&data[cursor..cursor + 4])? as usize;
    cursor += 4;
    if ct_len == 0 || cursor + ct_len != data.len() {
        return Err(DbError::InvalidFormat);
    }

    let key = derive_kek(password.as_bytes(), &salt, &kdf)?;
    let aad = backup_aad(&salt, &kdf);
    let plain = decrypt_bytes(&key, &nonce, &data[cursor..], &aad)
        .map_err(|_| DbError::AuthenticationFailed)?;
    serde_json::from_slice(&plain).map_err(|_| DbError::InvalidFormat)
}

pub fn export_backup_text(payload: &DbPayload, password: &str, kdf: KdfParams) -> DbResult<String> {
    let bytes = export_backup_bytes(payload, password, kdf)?;
    Ok(format!("{BACKUP_TEXT_PREFIX}{}", base64_encode(&bytes)))
}

pub fn import_backup_text(text: &str, password: &str) -> DbResult<DbPayload> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let encoded = compact
        .strip_prefix(BACKUP_TEXT_PREFIX)
        .ok_or(DbError::InvalidFormat)?;
    let bytes = base64_decode(encoded)?;
    import_backup_bytes(&bytes, password)
}

pub fn write_backup_file(
    path: &Path,
    payload: &DbPayload,
    password: &str,
    kdf: KdfParams,
) -> DbResult<()> {
    let bytes = export_backup_bytes(payload, password, kdf)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut out = BufWriter::new(File::create(path)?);
    out.write_all(&bytes)?;
    out.flush()?;
    out.get_ref().sync_all()?;
    Ok(())
}

pub fn read_backup_file(path: &Path, password: &str) -> DbResult<DbPayload> {
    let bytes = fs::read(path)?;
    import_backup_bytes(&bytes, password)
}

fn backup_aad(salt: &[u8; SALT_LEN], kdf: &KdfParams) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 2 + SALT_LEN + 12);
    aad.extend_from_slice(&BACKUP_MAGIC);
    aad.extend_from_slice(&BACKUP_VERSION.to_le_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&kdf.t_cost.to_le_bytes());
    aad.extend_from_slice(&kdf.p_cost.to_le_bytes());
    aad
}

fn read_u32_le(slice: &[u8]) -> DbResult<u32> {
    let arr: [u8; 4] = slice.try_into().map_err(|_| DbError::InvalidFormat)?;
    Ok(u32::from_le_bytes(arr))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (chunks, rem) = input.as_chunks::<3>();
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn base64_decode(input: &str) -> DbResult<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(DbError::InvalidFormat);
    }
    let (chunks, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, c) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let a = b64_val(c[0]).ok_or(DbError::InvalidFormat)? as u32;
        let b = b64_val(c[1]).ok_or(DbError::InvalidFormat)? as u32;
        let pad_c = c[2] == b'=';
        let pad_d = c[3] == b'=';
        if (pad_c || pad_d) && !is_last {
            return Err(DbError::InvalidFormat);
        }
        if pad_c && !pad_d {
            return Err(DbError::InvalidFormat);
        }
        let c_val = if pad_c {
            0
        } else {
            b64_val(c[2]).ok_or(DbError::InvalidFormat)? as u32
        };
        let d_val = if pad_d {
            0
        } else {
            b64_val(c[3]).ok_or(DbError::InvalidFormat)? as u32
        };
        let n = (a << 18) | (b << 12) | (c_val << 6) | d_val;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad_c {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad_d {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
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
    fn backup_text_and_bytes_round_trip() -> DbResult<()> {
        let mut payload = DbPayload::default();
        payload.settings.default_auto_lock_secs = 999;

        let text = export_backup_text(&payload, "bak-pw", fast_kdf())?;
        assert!(text.starts_with(BACKUP_TEXT_PREFIX));
        let wrapped = format!("{}\n  {}", &text[..12], &text[12..]);
        let restored = import_backup_text(&wrapped, "bak-pw")?;
        assert_eq!(restored.settings.default_auto_lock_secs, 999);

        assert!(matches!(
            import_backup_text(&text, "wrong"),
            Err(DbError::AuthenticationFailed)
        ));
        assert!(matches!(
            export_backup_bytes(&payload, "", fast_kdf()),
            Err(DbError::MasterPasswordRequired)
        ));
        Ok(())
    }

    #[test]
    fn backup_rejects_out_of_range_kdf() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&BACKUP_MAGIC);
        raw.extend_from_slice(&BACKUP_VERSION.to_le_bytes());
        raw.extend_from_slice(&[0u8; SALT_LEN]);
        raw.extend_from_slice(&[0u8; NONCE_LEN]);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.extend_from_slice(&3u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.push(0xAA);
        assert!(matches!(
            import_backup_bytes(&raw, "pw"),
            Err(DbError::Core(vault_core::VaultError::Kdf(_)))
        ));
    }

    #[test]
    fn base64_handles_all_padding_lengths() -> DbResult<()> {
        for sample in [b"a".as_slice(), b"ab", b"abc", b"abcd"] {
            assert_eq!(base64_decode(&base64_encode(sample))?, sample);
        }
        Ok(())
    }
}
