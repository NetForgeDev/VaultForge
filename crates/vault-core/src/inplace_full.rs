use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::crypto::{
    KEY_LEN, NONCE_LEN, PASSWORD_SLOT_LABEL, RECOVERY_SLOT_LABEL, decrypt_bytes,
    derive_chunk_nonce, encrypt_bytes, generate_recovery_key, parse_recovery_key, random_bytes,
    unwrap_dek, wrap_dek,
};
use crate::engine::{LockOptions, LockResult, UnlockResult, UnlockSecret};
use crate::error::{VaultError, VaultResult};
use crate::format::{
    FULL_FOOTER_MAGIC, FULL_FOOTER_TRAILER_LEN, ItemKind, LockMode, MAGIC, PublicHeader,
    SecretMetadata, has_full_footer_magic, read_header, write_header,
};
use crate::sealed::ProgressTracker;

const TAG_LEN: usize = 16;
const JOURNAL_MAGIC: [u8; 8] = *b"VFGJRN1\0";

pub fn is_full_in_place_footer(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < FULL_FOOTER_TRAILER_LEN as u64 {
        return false;
    }
    if file
        .seek(SeekFrom::End(-(FULL_FOOTER_MAGIC.len() as i64)))
        .is_err()
    {
        return false;
    }
    let mut tail = [0u8; FULL_FOOTER_MAGIC.len()];
    file.read_exact(&mut tail).is_ok() && has_full_footer_magic(&tail)
}

pub fn lock_file_in_place(
    source: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<LockResult> {
    if opts.chunk_size == 0 {
        return Err(VaultError::InvalidFormat);
    }
    let meta = fs::symlink_metadata(source)?;
    if !meta.is_file() {
        return Err(VaultError::InvalidPath(format!(
            "in-place Full AES requires a regular file: {}",
            source.display()
        )));
    }

    let original_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| VaultError::InvalidPath(source.display().to_string()))?;
    let payload_size = meta.len();
    let chunk_size = opts.chunk_size;
    let num_chunks_u64 = if payload_size == 0 {
        0
    } else {
        payload_size.div_ceil(chunk_size as u64)
    };
    let num_chunks = u32::try_from(num_chunks_u64).map_err(|_| VaultError::ChunkCounterOverflow)?;

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let (header, recovery_key) =
        build_header(&dek, original_name, payload_size, chunk_size as u32, opts)?;

    if let Some(p) = progress {
        p.files_total.store(1, Ordering::Relaxed);
        p.bytes_total.store(payload_size, Ordering::Relaxed);
    }

    let journal_path = journal_sibling_path(source);
    let mut file = fs::OpenOptions::new().read(true).write(true).open(source)?;
    let mut tags = Vec::with_capacity((num_chunks as usize) * TAG_LEN);
    let mut buf = vec![0u8; chunk_size];

    for idx in 0..num_chunks {
        if progress.is_some_and(ProgressTracker::is_cancelled) {
            rollback_encrypted(
                &mut file,
                &dek,
                &header.stream_nonce_prefix,
                chunk_size,
                payload_size,
                &tags,
            );
            let _ = fs::remove_file(&journal_path);
            return Err(VaultError::Cancelled);
        }

        let offset = (idx as u64) * (chunk_size as u64);
        let len = (payload_size - offset).min(chunk_size as u64) as usize;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut buf[..len])?;

        let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, idx);
        let sealed = encrypt_bytes(&dek, &nonce, &buf[..len], &chunk_aad(idx, payload_size))?;
        if sealed.len() != len + TAG_LEN {
            rollback_encrypted(
                &mut file,
                &dek,
                &header.stream_nonce_prefix,
                chunk_size,
                payload_size,
                &tags,
            );
            let _ = fs::remove_file(&journal_path);
            return Err(VaultError::InvalidFormat);
        }

        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&sealed[..len])?;
        tags.extend_from_slice(&sealed[len..]);

        // Persist lightweight progress marker so interrupted locks remain diagnosable.
        if idx % 16 == 0 || idx + 1 == num_chunks {
            let _ = write_journal(&journal_path, idx + 1, payload_size);
        }
        if let Some(p) = progress {
            p.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
        }
    }

    let mut footer = Vec::with_capacity(512 + tags.len());
    write_header(&mut footer, &header)?;
    footer.extend_from_slice(&tags);
    let footer_len = u32::try_from(footer.len()).map_err(|_| VaultError::InvalidFormat)?;
    footer.extend_from_slice(&footer_len.to_le_bytes());
    footer.extend_from_slice(&FULL_FOOTER_MAGIC);

    file.seek(SeekFrom::End(0))?;
    file.write_all(&footer)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    let _ = fs::remove_file(&journal_path);

    if let Some(p) = progress {
        p.files_done.store(1, Ordering::Relaxed);
    }
    if source != vault_path {
        fs::rename(source, vault_path)?;
    }
    Ok(LockResult {
        vault_path: vault_path.to_path_buf(),
        recovery_key,
    })
}

pub fn unlock_file_in_place(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    remove_vault: bool,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    let (header, tags, payload_size) = read_full_footer(vault_path)?;
    let dek = unlock_dek(&header, secret)?;
    let meta = decrypt_metadata(&header, &dek)?;
    if meta.payload_size != payload_size {
        return Err(VaultError::AuthenticationFailed);
    }

    let chunk_size = header.chunk_size as usize;
    let num_chunks_u64 = if payload_size == 0 {
        0
    } else {
        payload_size.div_ceil(chunk_size as u64)
    };
    let num_chunks = u32::try_from(num_chunks_u64).map_err(|_| VaultError::ChunkCounterOverflow)?;
    if tags.len() != (num_chunks as usize) * TAG_LEN {
        return Err(VaultError::InvalidFormat);
    }

    if let Some(p) = progress {
        p.files_total.store(1, Ordering::Relaxed);
        p.bytes_total.store(payload_size, Ordering::Relaxed);
    }

    fs::create_dir_all(dest_dir)?;
    let safe_name = sanitize_file_name(&meta.original_name)?;
    let restored_path = crate::engine::unique_restored_path(dest_dir, safe_name);

    if remove_vault {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(vault_path)?;
        let mut completed_tags = Vec::with_capacity(tags.len());
        let mut sealed = vec![0u8; chunk_size + TAG_LEN];

        for idx in 0..num_chunks {
            let offset = (idx as u64) * (chunk_size as u64);
            let len = (payload_size - offset).min(chunk_size as u64) as usize;
            let tag_start = (idx as usize) * TAG_LEN;
            let tag = &tags[tag_start..tag_start + TAG_LEN];

            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut sealed[..len])?;
            sealed[len..len + TAG_LEN].copy_from_slice(tag);

            let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, idx);
            let plain = match decrypt_bytes(
                &dek,
                &nonce,
                &sealed[..len + TAG_LEN],
                &chunk_aad(idx, payload_size),
            ) {
                Ok(p) => p,
                Err(err) => {
                    // Restore already-decrypted chunks back to ciphertext so nothing is half-exposed.
                    rollback_decrypted(
                        &mut file,
                        &dek,
                        &header.stream_nonce_prefix,
                        chunk_size,
                        payload_size,
                        idx,
                    );
                    return Err(err);
                }
            };

            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&plain)?;
            completed_tags.extend_from_slice(tag);

            if let Some(p) = progress {
                p.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
            }
        }

        file.set_len(payload_size)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        if vault_path != restored_path {
            fs::rename(vault_path, &restored_path)?;
        }
    } else {
        let mut src = File::open(vault_path)?;
        let mut out = File::create(&restored_path)?;
        let mut sealed = vec![0u8; chunk_size + TAG_LEN];
        for idx in 0..num_chunks {
            let offset = (idx as u64) * (chunk_size as u64);
            let len = (payload_size - offset).min(chunk_size as u64) as usize;
            let tag_start = (idx as usize) * TAG_LEN;
            src.seek(SeekFrom::Start(offset))?;
            src.read_exact(&mut sealed[..len])?;
            sealed[len..len + TAG_LEN].copy_from_slice(&tags[tag_start..tag_start + TAG_LEN]);

            let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, idx);
            let plain = decrypt_bytes(
                &dek,
                &nonce,
                &sealed[..len + TAG_LEN],
                &chunk_aad(idx, payload_size),
            )?;
            out.write_all(&plain)?;
            if let Some(p) = progress {
                p.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
            }
        }
        out.flush()?;
        out.sync_all()?;
    }

    if let Some(p) = progress {
        p.files_done.store(1, Ordering::Relaxed);
    }
    Ok(UnlockResult {
        restored_path,
        metadata: meta,
    })
}

pub fn read_full_footer(path: &Path) -> VaultResult<(PublicHeader, Vec<u8>, u64)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < FULL_FOOTER_TRAILER_LEN as u64 {
        return Err(VaultError::InvalidFormat);
    }

    file.seek(SeekFrom::End(-(FULL_FOOTER_TRAILER_LEN as i64)))?;
    let mut trailer = [0u8; FULL_FOOTER_TRAILER_LEN];
    file.read_exact(&mut trailer)?;
    let footer_len = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) as u64;
    if !has_full_footer_magic(&trailer[4..]) {
        return Err(VaultError::InvalidFormat);
    }

    let total_footer = footer_len + FULL_FOOTER_TRAILER_LEN as u64;
    if footer_len == 0 || total_footer > file_len {
        return Err(VaultError::InvalidFormat);
    }
    let payload_size = file_len - total_footer;
    file.seek(SeekFrom::Start(payload_size))?;

    let mut footer_bytes = vec![0u8; footer_len as usize];
    file.read_exact(&mut footer_bytes)?;
    let mut cursor = io::Cursor::new(footer_bytes.as_slice());
    let (header, _) = read_header(&mut cursor)?;
    let pos = cursor.position() as usize;
    let tags = footer_bytes[pos..].to_vec();
    Ok((header, tags, payload_size))
}

fn rollback_encrypted(
    file: &mut File,
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    chunk_size: usize,
    payload_size: u64,
    tags: &[u8],
) {
    let count = tags.len() / TAG_LEN;
    let mut sealed = vec![0u8; chunk_size + TAG_LEN];
    for idx in 0..count {
        let offset = (idx as u64) * (chunk_size as u64);
        let len = (payload_size - offset).min(chunk_size as u64) as usize;
        if file.seek(SeekFrom::Start(offset)).is_err()
            || file.read_exact(&mut sealed[..len]).is_err()
        {
            return;
        }
        sealed[len..len + TAG_LEN].copy_from_slice(&tags[idx * TAG_LEN..(idx + 1) * TAG_LEN]);
        let nonce = derive_chunk_nonce(prefix, idx as u32);
        if let Ok(plain) = decrypt_bytes(
            dek,
            &nonce,
            &sealed[..len + TAG_LEN],
            &chunk_aad(idx as u32, payload_size),
        ) {
            let _ = file
                .seek(SeekFrom::Start(offset))
                .and_then(|_| file.write_all(&plain));
        }
    }
    let _ = file.flush();
}

fn rollback_decrypted(
    file: &mut File,
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    chunk_size: usize,
    payload_size: u64,
    completed_count: u32,
) {
    let mut buf = vec![0u8; chunk_size];
    for idx in 0..completed_count {
        let offset = (idx as u64) * (chunk_size as u64);
        let len = (payload_size - offset).min(chunk_size as u64) as usize;
        if file.seek(SeekFrom::Start(offset)).is_err() || file.read_exact(&mut buf[..len]).is_err()
        {
            return;
        }
        let nonce = derive_chunk_nonce(prefix, idx);
        if let Ok(sealed) = encrypt_bytes(dek, &nonce, &buf[..len], &chunk_aad(idx, payload_size)) {
            let _ = file
                .seek(SeekFrom::Start(offset))
                .and_then(|_| file.write_all(&sealed[..len]));
        }
    }
    let _ = file.flush();
}

fn write_journal(path: &Path, next_chunk: u32, payload_size: u64) -> VaultResult<()> {
    let mut data = Vec::with_capacity(20);
    data.extend_from_slice(&JOURNAL_MAGIC);
    data.extend_from_slice(&next_chunk.to_le_bytes());
    data.extend_from_slice(&payload_size.to_le_bytes());
    let mut f = File::create(path)?;
    f.write_all(&data)?;
    f.flush()?;
    Ok(())
}

fn journal_sibling_path(source: &Path) -> PathBuf {
    let mut name = source.file_name().unwrap_or_default().to_os_string();
    name.push(".vfg-journal");
    source.with_file_name(name)
}

fn build_header(
    dek: &[u8; KEY_LEN],
    original_name: String,
    payload_size: u64,
    chunk_size: u32,
    opts: &LockOptions<'_>,
) -> VaultResult<(PublicHeader, Option<Zeroizing<String>>)> {
    let password_slot = wrap_dek(
        dek,
        opts.password.as_bytes(),
        PASSWORD_SLOT_LABEL,
        LockMode::FullStream,
        &opts.kdf,
    )?;
    let (recovery_slot, recovery_key) = if opts.create_recovery_key {
        let formatted = generate_recovery_key()?;
        let raw = parse_recovery_key(&formatted)?;
        let slot = wrap_dek(
            dek,
            raw.as_slice(),
            RECOVERY_SLOT_LABEL,
            LockMode::FullStream,
            &opts.kdf,
        )?;
        (Some(slot), Some(formatted))
    } else {
        (None, None)
    };
    let stream_nonce_prefix = random_bytes::<8>()?;
    let meta_nonce = random_bytes::<NONCE_LEN>()?;
    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = SecretMetadata {
        original_name,
        item_kind: ItemKind::File,
        payload_size,
        created_at_unix,
        vault_store_id: None,
    };
    let meta_json = Zeroizing::new(serde_json::to_vec(&meta)?);
    let mut header = PublicHeader {
        mode: LockMode::FullStream,
        kdf: opts.kdf,
        chunk_size,
        quick_header_bytes: 0,
        stream_nonce_prefix,
        password_slot,
        recovery_slot,
        meta_nonce,
        encrypted_meta: Vec::new(),
    };
    header.encrypted_meta = encrypt_bytes(dek, &header.meta_nonce, &meta_json, &meta_aad(&header))?;
    Ok((header, recovery_key))
}

fn unlock_dek(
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

fn decrypt_metadata(header: &PublicHeader, dek: &[u8; KEY_LEN]) -> VaultResult<SecretMetadata> {
    let plain = decrypt_bytes(
        dek,
        &header.meta_nonce,
        &header.encrypted_meta,
        &meta_aad(header),
    )?;
    Ok(serde_json::from_slice(&plain)?)
}

fn meta_aad(header: &PublicHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&FULL_FOOTER_MAGIC);
    aad.extend_from_slice(&header.chunk_size.to_le_bytes());
    aad.extend_from_slice(&header.stream_nonce_prefix);
    aad.extend_from_slice(&header.password_slot.salt);
    aad.push(u8::from(header.recovery_slot.is_some()));
    aad
}

fn chunk_aad(index: u32, payload_size: u64) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..4].copy_from_slice(&index.to_le_bytes());
    aad[4..].copy_from_slice(&payload_size.to_le_bytes());
    aad
}

fn sanitize_file_name(name: &str) -> VaultResult<&str> {
    let p = Path::new(name);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) if !name.contains('\0') => Ok(name),
        _ => Err(VaultError::InvalidFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;

    fn test_opts(password: &str) -> LockOptions<'_> {
        LockOptions {
            password,
            mode: LockMode::FullStream,
            create_recovery_key: true,
            kdf: KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            remove_source: true,
            chunk_size: 17,
            quick_header_bytes: 0,
        }
    }

    fn temp_dir(tag: &str) -> VaultResult<PathBuf> {
        let id = random_bytes::<4>()?;
        let dir = std::env::temp_dir().join(format!(
            "vf-full-ip-{tag}-{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3]
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn round_trip_multi_chunk_and_empty_file() -> VaultResult<()> {
        let dir = temp_dir("rt")?;
        for (name, payload) in [
            ("empty.bin", Vec::new()),
            ("multi.bin", (0..105).map(|i| (i * 3) as u8).collect()),
        ] {
            let src = dir.join(name);
            let vault = dir.join(format!("{name}.vfg"));
            fs::write(&src, &payload)?;
            let prog = ProgressTracker::new();
            let locked = lock_file_in_place(&src, &vault, &test_opts("pw-ok"), Some(&prog))?;
            assert!(is_full_in_place_footer(&vault));
            assert!(!src.exists());

            assert!(
                unlock_file_in_place(&vault, &dir, UnlockSecret::Password("wrong"), true, None)
                    .is_err()
            );
            let rk = locked.recovery_key.ok_or(VaultError::InvalidRecoveryKey)?;
            let unlocked =
                unlock_file_in_place(&vault, &dir, UnlockSecret::RecoveryKey(&rk), true, None)?;
            assert!(!vault.exists());
            assert_eq!(fs::read(&unlocked.restored_path)?, payload);
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_tampered_ciphertext_and_preserves_vault() -> VaultResult<()> {
        let dir = temp_dir("tamper")?;
        let src = dir.join("secret.dat");
        fs::write(&src, b"authenticated full in-place payload bytes!")?;
        let vault = dir.join("secret.dat.vfg");
        lock_file_in_place(&src, &vault, &test_opts("pw"), None)?;

        let mut raw = fs::read(&vault)?;
        raw[5] ^= 0xFF;
        fs::write(&vault, raw)?;
        assert!(
            unlock_file_in_place(&vault, &dir, UnlockSecret::Password("pw"), true, None).is_err()
        );
        assert!(vault.exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unlock_avoids_overwriting_existing_file() -> VaultResult<()> {
        let dir = temp_dir("collision")?;
        let src = dir.join("note.txt");
        let vault = dir.join("note.txt.vfg");
        fs::write(&src, b"original-locked")?;
        lock_file_in_place(&src, &vault, &test_opts("pw"), None)?;

        // Create a conflicting file with the exact same name before unlocking.
        fs::write(&src, b"keep-existing")?;
        let unlocked =
            unlock_file_in_place(&vault, &dir, UnlockSecret::Password("pw"), true, None)?;
        assert_eq!(fs::read(&src)?, b"keep-existing");
        assert_eq!(fs::read(&unlocked.restored_path)?, b"original-locked");
        assert_ne!(unlocked.restored_path, src);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cancel_rolls_back_source_bytes() -> VaultResult<()> {
        let dir = temp_dir("cancel")?;
        let src = dir.join("cancel.bin");
        let original = vec![42u8; 80];
        fs::write(&src, &original)?;
        let prog = ProgressTracker::new();
        prog.cancel();
        let err = lock_file_in_place(&src, &dir.join("cancel.vfg"), &test_opts("pw"), Some(&prog));
        assert!(matches!(err, Err(VaultError::Cancelled)));
        assert_eq!(fs::read(&src)?, original);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
