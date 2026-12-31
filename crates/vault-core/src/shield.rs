use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, random_bytes};
use crate::engine::{LockOptions, LockResult, UnlockResult, UnlockSecret};
use crate::error::{VaultError, VaultResult};
use crate::format::{
    FOLDER_META_FILE, ItemKind, LockMode, MAGIC, PublicHeader, SHIELD_FOOTER_MAGIC,
    SHIELD_FOOTER_TRAILER_LEN, SecretMetadata, write_header,
};
use crate::header_ops::{
    HeaderBuildSpec, decrypt_header_meta, sanitize_file_name, seal_public_header, unix_now_secs,
    unlock_header_dek,
};
use crate::progress::ProgressTracker;
use crate::sealed::{
    SealedFileEntry, SealedManifest, UnlockedStub, is_os_drive, is_reserved_drive_entry,
    open_sealed_stub, random_id, rollback_headers, seal_file_header, unseal_manifest_entries,
    walk_dir_files, write_stub_file,
};

pub fn is_shield_footer(path: &Path) -> bool {
    crate::header_ops::has_footer_magic(path, &SHIELD_FOOTER_MAGIC, SHIELD_FOOTER_TRAILER_LEN)
}

pub fn is_locked_folder(folder: &Path) -> bool {
    folder.is_dir() && folder.join(FOLDER_META_FILE).is_file()
}

pub fn folder_meta_path(folder: &Path) -> PathBuf {
    folder.join(FOLDER_META_FILE)
}

/// Locks a single file in-place for Shield Lock without copying any payload bytes
/// and without creating `.vaultforge-data`.
pub fn lock_shield_file_in_place(
    source: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
) -> VaultResult<LockResult> {
    let meta = fs::symlink_metadata(source)?;
    if !meta.is_file() {
        return Err(VaultError::InvalidPath(source.display().to_string()));
    }

    let original_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| VaultError::InvalidPath(source.display().to_string()))?;
    let payload_size = meta.len();
    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let secret_meta = SecretMetadata {
        original_name,
        item_kind: ItemKind::File,
        payload_size,
        created_at_unix: unix_now_secs(),
        vault_store_id: None,
    };
    let spec = HeaderBuildSpec {
        mode: LockMode::ShieldAcl,
        kdf: opts.kdf,
        chunk_size: 0,
        quick_header_bytes: 0,
        stream_nonce_prefix: random_bytes::<8>()?,
        password: opts.password,
        create_recovery_key: opts.create_recovery_key,
        fixed_recovery_key: opts.fixed_recovery_key,
        password_hint: opts.password_hint,
    };
    let (header, recovery_key) = seal_public_header(&dek, spec, &secret_meta, shield_aad)?;

    let mut footer = Vec::with_capacity(512);
    write_header(&mut footer, &header)?;
    let footer_len = u32::try_from(footer.len()).map_err(|_| VaultError::InvalidFormat)?;
    footer.extend_from_slice(&footer_len.to_le_bytes());
    footer.extend_from_slice(&SHIELD_FOOTER_MAGIC);

    let mut file = fs::OpenOptions::new().read(true).write(true).open(source)?;
    file.seek(SeekFrom::End(0))?;
    file.write_all(&footer)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    if source != vault_path {
        fs::rename(source, vault_path)?;
    }
    Ok(LockResult {
        vault_path: vault_path.to_path_buf(),
        recovery_key,
    })
}

pub fn unlock_shield_file_in_place(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    remove_vault: bool,
) -> VaultResult<UnlockResult> {
    let (header, payload_len) = read_shield_footer(vault_path)?;
    let dek = unlock_header_dek(&header, secret)?;
    let meta: SecretMetadata = decrypt_header_meta(&header, &dek, shield_aad)?;
    if meta.payload_size != payload_len {
        return Err(VaultError::AuthenticationFailed);
    }

    fs::create_dir_all(dest_dir)?;
    let safe_name = sanitize_file_name(&meta.original_name)?;
    let restored_path = crate::engine::unique_restored_path(dest_dir, safe_name);

    if remove_vault {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(vault_path)?;
        file.set_len(payload_len)?;
        file.sync_all()?;
        drop(file);
        if vault_path != restored_path {
            fs::rename(vault_path, &restored_path)?;
        }
    } else {
        let src = File::open(vault_path)?;
        let mut out = BufWriter::new(File::create(&restored_path)?);
        io::copy(&mut io::Read::by_ref(&mut src.take(payload_len)), &mut out)?;
        out.flush()?;
        out.get_ref().sync_all()?;
    }

    Ok(UnlockResult {
        restored_path,
        metadata: meta,
    })
}

pub fn read_shield_footer(path: &Path) -> VaultResult<(PublicHeader, u64)> {
    let (header, _, payload_len) = crate::header_ops::read_footer_parts(
        path,
        &SHIELD_FOOTER_MAGIC,
        SHIELD_FOOTER_TRAILER_LEN,
    )?;
    Ok((header, payload_len))
}

/// Locks a folder in-place (all files remain inside `folder`; metadata lives at `folder/.vaultforge-meta.vfg`).
pub fn lock_folder_in_place(
    folder: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<LockResult> {
    if !matches!(opts.mode, LockMode::QuickHeader | LockMode::ShieldAcl) {
        return Err(VaultError::InvalidFormat);
    }
    if !folder.is_dir() {
        return Err(VaultError::InvalidPath(folder.display().to_string()));
    }
    let meta_path = folder_meta_path(folder);
    if meta_path.exists() {
        return Err(VaultError::InvalidPath(
            "folder is already locked".to_owned(),
        ));
    }

    let original_name = folder
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| VaultError::InvalidPath(folder.display().to_string()))?;

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let stream_nonce_prefix = random_bytes::<8>()?;
    let sealed_files = if opts.mode == LockMode::QuickHeader {
        crate::sealed::seal_headers_in_dir(
            folder,
            &dek,
            &stream_nonce_prefix,
            opts.quick_header_bytes,
            progress,
        )?
    } else {
        Vec::new()
    };

    let manifest = SealedManifest {
        meta: SecretMetadata {
            original_name,
            item_kind: ItemKind::Directory,
            payload_size: 0,
            created_at_unix: unix_now_secs(),
            vault_store_id: None,
        },
        store_id: random_id()?,
        files: sealed_files,
        drive_root: false,
        in_place: true,
        drive_subdirs: Vec::new(),
        drive_files: Vec::new(),
    };

    let res = write_stub_file(&meta_path, &manifest, &dek, stream_nonce_prefix, opts);
    let Ok(recovery_key) = res else {
        rollback_headers(folder, &dek, &stream_nonce_prefix, &manifest.files);
        let _ = fs::remove_file(&meta_path);
        return Err(res.err().unwrap_or(VaultError::InvalidFormat));
    };

    Ok(LockResult {
        vault_path: meta_path,
        recovery_key,
    })
}

pub fn unlock_folder_in_place(
    folder_or_meta: &Path,
    secret: UnlockSecret<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    let (folder, meta_path) = if folder_or_meta.is_dir() {
        (
            folder_or_meta.to_path_buf(),
            folder_meta_path(folder_or_meta),
        )
    } else {
        let parent = folder_or_meta
            .parent()
            .ok_or_else(|| VaultError::InvalidPath(folder_or_meta.display().to_string()))?;
        (parent.to_path_buf(), folder_or_meta.to_path_buf())
    };

    let stub = open_sealed_stub(&meta_path, secret)?;
    unlock_opened_folder_in_place(&folder, stub, progress)
}

pub fn unlock_opened_folder_in_place(
    folder: &Path,
    stub: UnlockedStub,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    if !stub.manifest.in_place || stub.manifest.drive_root {
        return Err(VaultError::InvalidFormat);
    }
    unseal_manifest_entries(
        folder,
        &stub.manifest.files,
        &stub.dek,
        &stub.header.stream_nonce_prefix,
        progress,
    )?;
    let _ = fs::remove_file(&stub.vault_path);
    Ok(UnlockResult {
        restored_path: folder.to_path_buf(),
        metadata: stub.manifest.meta,
    })
}

/// Locks an entire non-OS drive in-place (keeping top-level files and folders at the drive root).
pub fn lock_drive_in_place(
    drive_root: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<(LockResult, Vec<PathBuf>, Vec<PathBuf>)> {
    if is_os_drive(drive_root) {
        return Err(VaultError::InvalidPath(
            "refusing to lock the operating system drive".to_owned(),
        ));
    }
    lock_drive_in_place_inner(drive_root, vault_path, opts, progress)
}

fn lock_drive_in_place_inner(
    drive_root: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<(LockResult, Vec<PathBuf>, Vec<PathBuf>)> {
    if !matches!(opts.mode, LockMode::QuickHeader | LockMode::ShieldAcl) {
        return Err(VaultError::InvalidFormat);
    }
    if vault_path.exists() {
        return Err(VaultError::InvalidPath(
            "drive is already locked".to_owned(),
        ));
    }

    let mut subdirs: Vec<String> = Vec::new();
    let mut subdir_paths: Vec<PathBuf> = Vec::new();
    let mut top_files: Vec<String> = Vec::new();
    let mut top_file_paths: Vec<PathBuf> = Vec::new();
    let mut files: Vec<(String, u64)> = Vec::new();

    for entry in fs::read_dir(drive_root)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.eq_ignore_ascii_case("desktop.ini")
            || name.eq_ignore_ascii_case(FOLDER_META_FILE)
            || is_reserved_drive_entry(&path, &name)
        {
            continue;
        }
        if meta.is_dir() {
            subdirs.push(name.clone());
            subdir_paths.push(path);
        } else if meta.is_file() {
            top_files.push(name.clone());
            top_file_paths.push(path);
            files.push((name, meta.len()));
        }
    }

    // Collect nested files inside subdirs when QuickHeader encrypts headers in-place.
    if opts.mode == LockMode::QuickHeader {
        let mut all_nested = Vec::new();
        for dir_name in &subdirs {
            walk_dir_files(&drive_root.join(dir_name), dir_name, true, &mut all_nested)?;
        }
        files.extend(all_nested);
    }

    if subdirs.is_empty() && files.is_empty() {
        return Err(VaultError::InvalidPath(
            "no lockable files or folders found on this drive".to_owned(),
        ));
    }

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let stream_nonce_prefix = random_bytes::<8>()?;
    let mut sealed_files = Vec::new();

    if opts.mode == LockMode::QuickHeader {
        if let Some(p) = progress {
            p.files_total.store(files.len() as u64, Ordering::Relaxed);
            let total_head: u64 = files
                .iter()
                .map(|(_, len)| (*len).min(opts.quick_header_bytes))
                .sum();
            p.bytes_total.store(total_head, Ordering::Relaxed);
        }
        for (idx, (rel_path, file_len)) in files.into_iter().enumerate() {
            if progress.is_some_and(ProgressTracker::wait_while_paused) {
                rollback_headers(drive_root, &dek, &stream_nonce_prefix, &sealed_files);
                return Err(VaultError::Cancelled);
            }
            let file_index = u32::try_from(idx).map_err(|_| VaultError::ChunkCounterOverflow)?;
            let head_len = file_len.min(opts.quick_header_bytes) as usize;
            let tag = match seal_file_header(
                &drive_root.join(&rel_path),
                head_len,
                &dek,
                &stream_nonce_prefix,
                file_index,
            ) {
                Ok(t) => t,
                Err(err) => {
                    rollback_headers(drive_root, &dek, &stream_nonce_prefix, &sealed_files);
                    return Err(err);
                }
            };
            sealed_files.push(SealedFileEntry {
                rel_path,
                head_len,
                tag,
                file_index,
            });
            if let Some(p) = progress {
                p.files_done.fetch_add(1, Ordering::Relaxed);
                p.bytes_done.fetch_add(head_len as u64, Ordering::Relaxed);
            }
        }
    }

    let manifest = SealedManifest {
        meta: SecretMetadata {
            original_name: "Drive".to_owned(),
            item_kind: ItemKind::Bundle,
            payload_size: 0,
            created_at_unix: unix_now_secs(),
            vault_store_id: None,
        },
        store_id: random_id()?,
        files: sealed_files,
        drive_root: true,
        in_place: true,
        drive_subdirs: subdirs,
        drive_files: top_files,
    };

    let res = write_stub_file(vault_path, &manifest, &dek, stream_nonce_prefix, opts);
    let Ok(recovery_key) = res else {
        rollback_headers(drive_root, &dek, &stream_nonce_prefix, &manifest.files);
        let _ = fs::remove_file(vault_path);
        return Err(res.err().unwrap_or(VaultError::InvalidFormat));
    };

    Ok((
        LockResult {
            vault_path: vault_path.to_path_buf(),
            recovery_key,
        },
        subdir_paths,
        top_file_paths,
    ))
}

pub fn peek_in_place_drive_subdirs(
    vault_path: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<Vec<PathBuf>> {
    Ok(open_sealed_stub(vault_path, secret)?.in_place_drive_subdirs())
}

pub fn unlock_drive_in_place(
    vault_path: &Path,
    secret: UnlockSecret<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    let stub = open_sealed_stub(vault_path, secret)?;
    unlock_opened_drive_in_place(stub, progress)
}

pub(crate) fn drive_root_from_stub(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some(crate::sealed::SEALED_STORAGE_DIR) {
        return parent.parent().unwrap_or(parent).to_path_buf();
    }
    parent.to_path_buf()
}

pub fn unlock_opened_drive_in_place(
    stub: UnlockedStub,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    if !stub.manifest.in_place || !stub.manifest.drive_root {
        return Err(VaultError::InvalidFormat);
    }
    let drive_root = drive_root_from_stub(&stub.vault_path);
    unseal_manifest_entries(
        &drive_root,
        &stub.manifest.files,
        &stub.dek,
        &stub.header.stream_nonce_prefix,
        progress,
    )?;
    let _ = fs::remove_file(&stub.vault_path);
    Ok(UnlockResult {
        restored_path: drive_root,
        metadata: stub.manifest.meta,
    })
}

fn shield_aad(header: &PublicHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&SHIELD_FOOTER_MAGIC);
    aad.extend_from_slice(&header.password_slot.salt);
    aad.push(u8::from(header.recovery_slot.is_some()));
    crate::format::append_hint_aad(&mut aad, header.password_hint.as_deref());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;

    fn test_opts(mode: LockMode) -> LockOptions<'static> {
        LockOptions {
            password: "pw",
            mode,
            create_recovery_key: true,
            kdf: KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            remove_source: true,
            chunk_size: 16,
            quick_header_bytes: 32,
            fixed_recovery_key: None,
            password_hint: None,
        }
    }

    fn temp_dir(tag: &str) -> VaultResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!("vf-shield-{tag}-{}", random_id()?));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn shield_single_file_in_place_has_no_hidden_storage() -> VaultResult<()> {
        let dir = temp_dir("file")?;
        let src = dir.join("doc.pdf");
        let original = b"zero-copy shield single file bytes";
        fs::write(&src, original)?;
        let vault = dir.join("doc.pdf.vfg");

        lock_shield_file_in_place(&src, &vault, &test_opts(LockMode::ShieldAcl))?;
        assert!(!src.exists());
        assert!(is_shield_footer(&vault));
        assert!(!dir.join(crate::sealed::SEALED_STORAGE_DIR).exists());

        let unlocked =
            unlock_shield_file_in_place(&vault, &dir, UnlockSecret::Password("pw"), true)?;
        assert!(!vault.exists());
        assert_eq!(fs::read(&unlocked.restored_path)?, original);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn in_place_folder_keeps_files_together_and_supports_cancel() -> VaultResult<()> {
        let dir = temp_dir("folder")?;
        let folder = dir.join("Photos");
        fs::create_dir_all(folder.join("sub"))?;
        fs::write(folder.join("sub/pic.bin"), vec![11u8; 80])?;

        lock_folder_in_place(&folder, &test_opts(LockMode::QuickHeader), None)?;
        assert!(is_locked_folder(&folder));
        assert!(!dir.join(crate::sealed::SEALED_STORAGE_DIR).exists());

        let cancel_prog = ProgressTracker::new();
        cancel_prog.cancel();
        let err = unlock_folder_in_place(&folder, UnlockSecret::Password("pw"), Some(&cancel_prog));
        assert!(matches!(err, Err(VaultError::Cancelled)));
        assert!(is_locked_folder(&folder));

        unlock_folder_in_place(&folder, UnlockSecret::Password("pw"), None)?;
        assert!(!is_locked_folder(&folder));
        assert_eq!(fs::read(folder.join("sub/pic.bin"))?, vec![11u8; 80]);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn in_place_folder_hint_survives_move() -> VaultResult<()> {
        let dir = temp_dir("folder_hint")?;
        let folder = dir.join("SecretFolder");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("a.txt"), b"data")?;

        let mut opts = test_opts(LockMode::QuickHeader);
        opts.password_hint = Some("office pin");
        lock_folder_in_place(&folder, &opts, None)?;

        let moved = dir.join("MovedFolder");
        fs::rename(&folder, &moved)?;
        assert_eq!(
            crate::engine::peek_vault_hint(&moved)?,
            Some("office pin".to_owned())
        );

        unlock_folder_in_place(&moved, UnlockSecret::Password("pw"), None)?;
        assert_eq!(fs::read(moved.join("a.txt"))?, b"data");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn in_place_drive_locks_without_moving_folders() -> VaultResult<()> {
        let dir = temp_dir("drive")?;
        fs::create_dir_all(dir.join("System Volume Information"))?;
        fs::create_dir_all(dir.join("Projects"))?;
        fs::write(dir.join("Projects/code.rs"), b"fn main() {}")?;
        fs::write(dir.join("readme.txt"), b"hello drive")?;

        let stub = dir.join("Drive.vfg");
        let (_, subdirs, top_files) =
            lock_drive_in_place_inner(&dir, &stub, &test_opts(LockMode::QuickHeader), None)?;
        assert_eq!(subdirs.len(), 1);
        assert_eq!(top_files, vec![dir.join("readme.txt")]);
        assert_eq!(
            open_sealed_stub(&stub, UnlockSecret::Password("pw"))?.in_place_drive_files(),
            vec![dir.join("readme.txt")]
        );
        assert!(
            lock_drive_in_place_inner(&dir, &stub, &test_opts(LockMode::QuickHeader), None)
                .is_err()
        );
        assert!(dir.join("Projects").exists());
        assert!(!dir.join(crate::sealed::SEALED_STORAGE_DIR).exists());
        assert_eq!(
            peek_in_place_drive_subdirs(&stub, UnlockSecret::Password("pw"))?,
            vec![dir.join("Projects")]
        );

        unlock_drive_in_place(&stub, UnlockSecret::Password("pw"), None)?;
        assert!(!stub.exists());
        assert_eq!(fs::read(dir.join("Projects/code.rs"))?, b"fn main() {}");
        assert_eq!(fs::read(dir.join("readme.txt"))?, b"hello drive");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
