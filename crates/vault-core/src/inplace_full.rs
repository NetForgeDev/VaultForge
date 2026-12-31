use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes, random_bytes};
use crate::engine::{LockOptions, LockResult, UnlockResult, UnlockSecret};
use crate::error::{VaultError, VaultResult};
use crate::format::{
    FULL_FOOTER_MAGIC, FULL_FOOTER_TRAILER_LEN, ItemKind, LockMode, MAGIC, PublicHeader,
    SecretMetadata,
};
use crate::header_ops::{
    HeaderBuildSpec, decrypt_header_meta, sanitize_file_name, seal_public_header, unix_now_secs,
    unlock_header_dek,
};
use crate::progress::ProgressTracker;

pub(crate) const TAG_LEN: usize = 16;

pub fn is_full_in_place_footer(path: &Path) -> bool {
    crate::header_ops::has_footer_magic(path, &FULL_FOOTER_MAGIC, FULL_FOOTER_TRAILER_LEN)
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

    crate::resume::run_new_in_place_lock(crate::resume::NewInPlaceLock {
        source,
        vault_path,
        header: &header,
        dek: &dek,
        payload_size,
        chunk_size,
        num_chunks,
        recovery_key,
        progress,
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
        let journal_path = crate::unlock_resume::unlock_resume_sibling_path(vault_path);
        if num_chunks > 0 {
            let (mut journal, start_chunk) = crate::unlock_resume::UnlockJournal::open_or_create(
                &journal_path,
                &mut file,
                &dek,
                &header.stream_nonce_prefix,
                payload_size,
                chunk_size,
                num_chunks,
                &tags,
            )?;
            if let Some(p) = progress {
                let done = ((start_chunk as u64) * (chunk_size as u64)).min(payload_size);
                p.bytes_done.store(done, Ordering::Relaxed);
            }

            let mut sealed = vec![0u8; chunk_size + TAG_LEN];
            for idx in start_chunk..num_chunks {
                if progress.is_some_and(ProgressTracker::wait_while_paused) {
                    rollback_decrypted(
                        &mut file,
                        &dek,
                        &header.stream_nonce_prefix,
                        chunk_size,
                        payload_size,
                        idx,
                    );
                    drop(journal);
                    let _ = fs::remove_file(&journal_path);
                    return Err(VaultError::Cancelled);
                }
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
                        drop(journal);
                        let _ = fs::remove_file(&journal_path);
                        return Err(err);
                    }
                };

                // Save original ciphertext shadow before overwriting main file chunk.
                journal.record_shadow(idx, &sealed[..len])?;

                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&plain)?;
                file.sync_data()?;

                journal.commit_chunk(idx)?;

                if let Some(p) = progress {
                    p.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
                }
            }
            drop(journal);
        }

        file.set_len(payload_size)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        let _ = fs::remove_file(&journal_path);
        if vault_path != restored_path {
            fs::rename(vault_path, &restored_path)?;
        }
    } else {
        let mut src = File::open(vault_path)?;
        let mut out = File::create(&restored_path)?;
        let mut sealed = vec![0u8; chunk_size + TAG_LEN];
        let copy_res = (|| -> VaultResult<()> {
            for idx in 0..num_chunks {
                if progress.is_some_and(ProgressTracker::wait_while_paused) {
                    return Err(VaultError::Cancelled);
                }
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
            Ok(())
        })();
        if let Err(err) = copy_res {
            drop(out);
            let _ = fs::remove_file(&restored_path);
            return Err(err);
        }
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
    crate::header_ops::read_footer_parts(path, &FULL_FOOTER_MAGIC, FULL_FOOTER_TRAILER_LEN)
}

pub(crate) fn rollback_encrypted(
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
    let _ = file.sync_all();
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
    let _ = file.sync_all();
}

pub(crate) fn build_header(
    dek: &[u8; KEY_LEN],
    original_name: String,
    payload_size: u64,
    chunk_size: u32,
    opts: &LockOptions<'_>,
) -> VaultResult<(PublicHeader, Option<Zeroizing<String>>)> {
    let meta = SecretMetadata {
        original_name,
        item_kind: ItemKind::File,
        payload_size,
        created_at_unix: unix_now_secs(),
        vault_store_id: None,
    };
    let spec = HeaderBuildSpec {
        mode: LockMode::FullStream,
        kdf: opts.kdf,
        chunk_size,
        quick_header_bytes: 0,
        stream_nonce_prefix: random_bytes::<8>()?,
        password: opts.password,
        create_recovery_key: opts.create_recovery_key,
        fixed_recovery_key: opts.fixed_recovery_key,
        password_hint: opts.password_hint,
    };
    seal_public_header(dek, spec, &meta, meta_aad)
}

pub(crate) fn unlock_dek(
    header: &PublicHeader,
    secret: UnlockSecret<'_>,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    unlock_header_dek(header, secret)
}

fn decrypt_metadata(header: &PublicHeader, dek: &[u8; KEY_LEN]) -> VaultResult<SecretMetadata> {
    decrypt_header_meta(header, dek, meta_aad)
}

fn meta_aad(header: &PublicHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&FULL_FOOTER_MAGIC);
    aad.extend_from_slice(&header.chunk_size.to_le_bytes());
    aad.extend_from_slice(&header.stream_nonce_prefix);
    aad.extend_from_slice(&header.password_slot.salt);
    aad.push(u8::from(header.recovery_slot.is_some()));
    crate::format::append_hint_aad(&mut aad, header.password_hint.as_deref());
    aad
}

pub(crate) fn chunk_aad(index: u32, payload_size: u64) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..4].copy_from_slice(&index.to_le_bytes());
    aad[4..].copy_from_slice(&payload_size.to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;
    use std::path::PathBuf;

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
            fixed_recovery_key: None,
            password_hint: None,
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
    fn unlock_cancel_rolls_back_ciphertext() -> VaultResult<()> {
        let dir = temp_dir("unlock_cancel")?;
        let src = dir.join("keep.bin");
        let original = vec![19u8; 80];
        fs::write(&src, &original)?;
        let vault = dir.join("keep.bin.vfg");
        lock_file_in_place(&src, &vault, &test_opts("pw"), None)?;

        let prog = ProgressTracker::new();
        prog.cancel();
        let err = unlock_file_in_place(
            &vault,
            &dir,
            UnlockSecret::Password("pw"),
            true,
            Some(&prog),
        );
        assert!(matches!(err, Err(VaultError::Cancelled)));
        assert!(vault.exists());

        let unlocked =
            unlock_file_in_place(&vault, &dir, UnlockSecret::Password("pw"), true, None)?;
        assert_eq!(fs::read(&unlocked.restored_path)?, original);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unlock_recovers_from_simulated_power_loss_and_preserves_journal_on_bad_pw() -> VaultResult<()>
    {
        let dir = temp_dir("unlock_crash")?;
        let src = dir.join("video.bin");
        let original: Vec<u8> = (0..68).map(|i| (i * 13) as u8).collect();
        fs::write(&src, &original)?;
        let vault = dir.join("video.bin.vfg");
        let opts = test_opts("pw-unl");
        lock_file_in_place(&src, &vault, &opts, None)?;

        let (header, tags, payload_size) = read_full_footer(&vault)?;
        let dek = unlock_dek(&header, UnlockSecret::Password("pw-unl"))?;
        let chunk_size = header.chunk_size as usize;
        let num_chunks = payload_size.div_ceil(chunk_size as u64) as u32;
        let journal_path = crate::unlock_resume::unlock_resume_sibling_path(&vault);

        // Simulate power dying mid-write on chunk 1: chunk 0 decrypted, chunk 1 ciphertext in shadow,
        // and chunk 1 overwritten with corrupted bytes in the main vault file.
        let mut vault_file = fs::OpenOptions::new().read(true).write(true).open(&vault)?;
        let (mut journal, start) = crate::unlock_resume::UnlockJournal::open_or_create(
            &journal_path,
            &mut vault_file,
            &dek,
            &header.stream_nonce_prefix,
            payload_size,
            chunk_size,
            num_chunks,
            &tags,
        )?;
        assert_eq!(start, 0);

        let mut ct1 = vec![0u8; chunk_size];
        vault_file.seek(SeekFrom::Start(chunk_size as u64))?;
        vault_file.read_exact(&mut ct1)?;

        vault_file.seek(SeekFrom::Start(0))?;
        vault_file.write_all(&original[..chunk_size])?;
        journal.commit_chunk(0)?;
        journal.record_shadow(1, &ct1)?;
        vault_file.seek(SeekFrom::Start(chunk_size as u64))?;
        vault_file.write_all(&vec![0xEE; chunk_size])?;
        vault_file.sync_all()?;
        drop(journal);
        drop(vault_file);

        // Wrong password must fail before touching the recovery journal.
        assert!(
            unlock_file_in_place(&vault, &dir, UnlockSecret::Password("wrong"), true, None)
                .is_err()
        );
        assert!(journal_path.exists());

        let unlocked =
            unlock_file_in_place(&vault, &dir, UnlockSecret::Password("pw-unl"), true, None)?;
        assert!(!journal_path.exists());
        assert_eq!(fs::read(&unlocked.restored_path)?, original);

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
