use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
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
use crate::format::{KdfParams, LockMode, MAX_HINT_BYTES, PublicHeader, read_header};

pub(crate) struct HeaderBuildSpec<'a> {
    pub mode: LockMode,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub quick_header_bytes: u64,
    pub stream_nonce_prefix: [u8; 8],
    pub password: &'a str,
    pub create_recovery_key: bool,
    pub fixed_recovery_key: Option<&'a str>,
    pub password_hint: Option<&'a str>,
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
        let formatted = match spec.fixed_recovery_key {
            Some(existing) if !existing.trim().is_empty() => {
                // Validate before wrapping so a corrupt key can never produce an unusable slot.
                let _ = parse_recovery_key(existing)?;
                Zeroizing::new(existing.trim().to_owned())
            }
            _ => generate_recovery_key()?,
        };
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

    let password_hint = normalize_hint(spec.password_hint)?;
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
        password_hint,
    };
    let aad = aad_fn(&header);
    header.encrypted_meta = encrypt_bytes(dek, &header.meta_nonce, &meta_json, &aad)?;
    Ok((header, recovery_key))
}

fn normalize_hint(raw: Option<&str>) -> VaultResult<Option<String>> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if text.len() > MAX_HINT_BYTES {
        return Err(VaultError::InvalidPath(format!(
            "password hint is too long (max {MAX_HINT_BYTES} bytes)"
        )));
    }
    Ok(Some(text.to_owned()))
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

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn sanitize_file_name(name: &str) -> VaultResult<&str> {
    let p = Path::new(name);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) if !name.contains('\0') => Ok(name),
        _ => Err(VaultError::InvalidFormat),
    }
}

pub fn temp_sibling_path(target: &Path) -> PathBuf {
    let nonce = random_bytes::<4>().unwrap_or([0x5a; 4]);
    let suffix = format!(
        ".{:02x}{:02x}{:02x}{:02x}.tmp",
        nonce[0], nonce[1], nonce[2], nonce[3]
    );
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    target.with_file_name(name)
}

pub(crate) fn has_footer_magic(path: &Path, magic: &[u8; 8], trailer_len: usize) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < trailer_len as u64 {
        return false;
    }
    if file.seek(SeekFrom::End(-(magic.len() as i64))).is_err() {
        return false;
    }
    let mut tail = [0u8; 8];
    file.read_exact(&mut tail).is_ok() && tail == *magic
}

pub(crate) fn read_footer_parts(
    path: &Path,
    magic: &[u8; 8],
    trailer_len: usize,
) -> VaultResult<(PublicHeader, Vec<u8>, u64)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < trailer_len as u64 {
        return Err(VaultError::InvalidFormat);
    }
    file.seek(SeekFrom::End(-(trailer_len as i64)))?;
    let mut trailer = vec![0u8; trailer_len];
    file.read_exact(&mut trailer)?;
    let footer_len = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) as u64;
    if &trailer[4..] != magic {
        return Err(VaultError::InvalidFormat);
    }
    let total_footer = footer_len + trailer_len as u64;
    if footer_len == 0 || total_footer > file_len {
        return Err(VaultError::InvalidFormat);
    }
    let payload_len = file_len - total_footer;
    file.seek(SeekFrom::Start(payload_len))?;
    let mut footer_bytes = vec![0u8; footer_len as usize];
    file.read_exact(&mut footer_bytes)?;
    let mut cursor = io::Cursor::new(footer_bytes.as_slice());
    let (header, _) = read_header(&mut cursor)?;
    let pos = cursor.position() as usize;
    Ok((header, footer_bytes[pos..].to_vec(), payload_len))
}

pub(crate) fn read_u32_le<R: Read>(reader: &mut R) -> VaultResult<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

pub(crate) fn read_u64_le<R: Read>(reader: &mut R) -> VaultResult<u64> {
    let mut b = [0u8; 8];
    reader.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

pub fn measure_path_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| measure_path_bytes(&e.path()))
        .fold(0u64, u64::saturating_add)
}

pub fn unique_numbered_path(dest_dir: &Path, stem: &str, ext: Option<&str>) -> PathBuf {
    let format_name = |suffix: Option<u32>| -> String {
        match (suffix, ext) {
            (None, Some(e)) => format!("{stem}.{e}"),
            (None, None) => stem.to_owned(),
            (Some(n), Some(e)) => format!("{stem} ({n}).{e}"),
            (Some(n), None) => format!("{stem} ({n})"),
        }
    };
    let base = dest_dir.join(format_name(None));
    if !base.exists() {
        return base;
    }
    for n in 1..10_000 {
        let candidate = dest_dir.join(format_name(Some(n)));
        if !candidate.exists() {
            return candidate;
        }
    }
    base
}

pub(crate) fn unique_restored_path(dest_dir: &Path, name: &str) -> PathBuf {
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let ext = path.extension().and_then(|e| e.to_str());
    unique_numbered_path(dest_dir, stem, ext)
}
