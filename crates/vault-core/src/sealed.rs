use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes, random_bytes};
use crate::engine::{LockOptions, LockResult, UnlockResult, UnlockSecret};
use crate::error::{VaultError, VaultResult};
use crate::format::{
    ItemKind, LockMode, MAGIC, PublicHeader, SecretMetadata, read_header, write_header,
};
use crate::header_ops::{HeaderBuildSpec, seal_public_header, unlock_header_dek};

pub const SEALED_STORAGE_DIR: &str = ".vaultforge-data";
const DATA_SUBDIR: &str = "data";
const TAG_LEN: usize = 16;

#[derive(Debug, Default)]
pub struct ProgressTracker {
    pub files_done: AtomicU64,
    pub files_total: AtomicU64,
    pub bytes_done: AtomicU64,
    pub bytes_total: AtomicU64,
    pub cancelled: AtomicBool,
    pub paused: AtomicBool,
    pub save_requested: AtomicBool,
}

impl ProgressTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_save_requested(&self) -> bool {
        self.save_requested.load(Ordering::Relaxed)
    }

    pub fn request_save_pause(&self) {
        self.save_requested.store(true, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);
    }

    /// Blocks cleanly while paused and returns `true` if cancelled.
    pub fn wait_while_paused(&self) -> bool {
        while self.is_paused() && !self.is_cancelled() && !self.is_save_requested() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.is_cancelled()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SealedFileEntry {
    pub(crate) rel_path: String,
    pub(crate) head_len: usize,
    pub(crate) tag: [u8; TAG_LEN],
    pub(crate) file_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SealedManifest {
    pub(crate) meta: SecretMetadata,
    pub(crate) store_id: String,
    pub(crate) files: Vec<SealedFileEntry>,
    #[serde(default)]
    pub(crate) drive_root: bool,
    #[serde(default)]
    pub(crate) in_place: bool,
    #[serde(default)]
    pub(crate) drive_subdirs: Vec<String>,
}

pub struct SealedLockOutput {
    pub lock_result: LockResult,
    pub storage_dir: PathBuf,
    pub stealth_root: PathBuf,
}

pub struct UnlockedStub {
    pub vault_path: PathBuf,
    pub header: PublicHeader,
    pub(crate) manifest: SealedManifest,
    pub(crate) dek: Zeroizing<[u8; KEY_LEN]>,
}

impl UnlockedStub {
    pub fn lock_mode(&self) -> LockMode {
        self.header.mode
    }

    pub fn is_in_place(&self) -> bool {
        self.manifest.in_place
    }

    pub fn is_drive_root(&self) -> bool {
        self.manifest.drive_root
    }

    pub fn storage_dir(&self) -> PathBuf {
        let parent = self.vault_path.parent().unwrap_or_else(|| Path::new("."));
        parent
            .join(SEALED_STORAGE_DIR)
            .join(&self.manifest.store_id)
    }

    pub fn in_place_drive_subdirs(&self) -> Vec<PathBuf> {
        if !self.manifest.in_place || !self.manifest.drive_root {
            return Vec::new();
        }
        let root = self.vault_path.parent().unwrap_or_else(|| Path::new("."));
        self.manifest
            .drive_subdirs
            .iter()
            .filter_map(|name| validate_rel_path(name).ok().map(|rel| root.join(rel)))
            .collect()
    }
}

pub fn open_sealed_stub(vault_path: &Path, secret: UnlockSecret<'_>) -> VaultResult<UnlockedStub> {
    let (header, manifest, dek) = read_stub(vault_path, secret)?;
    Ok(UnlockedStub {
        vault_path: vault_path.to_path_buf(),
        header,
        manifest,
        dek,
    })
}

pub fn lock_sealed_path(
    source: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<SealedLockOutput> {
    if !matches!(opts.mode, LockMode::QuickHeader | LockMode::ShieldAcl) {
        return Err(VaultError::InvalidFormat);
    }

    let meta = fs::symlink_metadata(source)?;
    let item_kind = if meta.is_dir() {
        ItemKind::Directory
    } else if meta.is_file() {
        ItemKind::File
    } else {
        return Err(VaultError::InvalidPath(source.display().to_string()));
    };

    let original_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| VaultError::InvalidPath(source.display().to_string()))?;

    let parent = source.parent().unwrap_or_else(|| Path::new("."));
    let stealth_root = parent.join(SEALED_STORAGE_DIR);
    let store_id = random_id()?;
    let storage_dir = stealth_root.join(&store_id);
    let data_path = storage_dir.join(DATA_SUBDIR);
    fs::create_dir_all(&storage_dir)?;

    // Instant O(1) same-volume move so the original folder/file cannot be browsed or edited.
    if let Err(err) = fs::rename(source, &data_path) {
        let _ = fs::remove_dir_all(&storage_dir);
        return Err(VaultError::Io(err));
    }

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let stream_nonce_prefix = random_bytes::<8>()?;
    let sealed_files = if opts.mode == LockMode::QuickHeader {
        match seal_headers_in_dir(
            &data_path,
            &dek,
            &stream_nonce_prefix,
            opts.quick_header_bytes,
            progress,
        ) {
            Ok(files) => files,
            Err(err) => {
                let _ = fs::rename(&data_path, source);
                let _ = fs::remove_dir_all(&storage_dir);
                return Err(err);
            }
        }
    } else {
        Vec::new()
    };

    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = SealedManifest {
        meta: SecretMetadata {
            original_name,
            item_kind,
            payload_size: if item_kind == ItemKind::File {
                meta.len()
            } else {
                0
            },
            created_at_unix,
            vault_store_id: Some(store_id.clone()),
        },
        store_id,
        files: sealed_files,
        drive_root: false,
        in_place: false,
        drive_subdirs: Vec::new(),
    };

    let write_res = write_stub_file(vault_path, &manifest, &dek, stream_nonce_prefix, opts);
    if let Err(err) = write_res {
        rollback_headers(&data_path, &dek, &stream_nonce_prefix, &manifest.files);
        let _ = fs::rename(&data_path, source);
        let _ = fs::remove_dir_all(&storage_dir);
        return Err(err);
    }

    Ok(SealedLockOutput {
        lock_result: LockResult {
            vault_path: vault_path.to_path_buf(),
            recovery_key: write_res.ok().flatten(),
        },
        storage_dir,
        stealth_root,
    })
}

pub fn is_sealed_stub(vault_path: &Path) -> bool {
    let Ok(file) = File::open(vault_path) else {
        return false;
    };
    let mut reader = BufReader::new(file);
    let Ok((header, _)) = read_header(&mut reader) else {
        return false;
    };
    header.mode == LockMode::ShieldAcl
        || (header.mode == LockMode::QuickHeader && header.chunk_size == 0)
}

pub fn peek_sealed_storage_dir(
    vault_path: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<PathBuf> {
    let (header, manifest, _) = read_stub(vault_path, secret)?;
    let _ = header;
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(SEALED_STORAGE_DIR).join(manifest.store_id))
}

pub fn unlock_sealed_path(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    let stub = open_sealed_stub(vault_path, secret)?;
    unlock_opened_sealed_stub(stub, dest_dir, progress)
}

pub fn unlock_opened_sealed_stub(
    stub: UnlockedStub,
    dest_dir: &Path,
    progress: Option<&ProgressTracker>,
) -> VaultResult<UnlockResult> {
    let parent = stub.vault_path.parent().unwrap_or_else(|| Path::new("."));
    let stealth_root = parent.join(SEALED_STORAGE_DIR);
    let storage_dir = stealth_root.join(&stub.manifest.store_id);
    let data_path = storage_dir.join(DATA_SUBDIR);
    if !data_path.exists() {
        return Err(VaultError::InvalidPath(format!(
            "missing sealed storage: {}",
            data_path.display()
        )));
    }

    unseal_manifest_entries(
        &data_path,
        &stub.manifest.files,
        &stub.dek,
        &stub.header.stream_nonce_prefix,
        progress,
    )?;

    fs::create_dir_all(dest_dir)?;
    let restored_path = if stub.manifest.drive_root {
        for entry in fs::read_dir(&data_path)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| VaultError::InvalidFormat)?;
            let target = crate::engine::unique_restored_path(dest_dir, &name);
            fs::rename(entry.path(), target)?;
        }
        let _ = fs::remove_dir_all(&data_path);
        dest_dir.to_path_buf()
    } else {
        let safe_name = validate_rel_path(&stub.manifest.meta.original_name)?;
        let target = crate::engine::unique_restored_path(dest_dir, &safe_name.to_string_lossy());
        fs::rename(&data_path, &target)?;
        target
    };
    let _ = fs::remove_dir_all(&storage_dir);
    // Clean up `.vaultforge-data` when no sealed containers remain on this folder.
    let _ = fs::remove_dir(&stealth_root);
    let _ = fs::remove_file(&stub.vault_path);

    Ok(UnlockResult {
        restored_path,
        metadata: stub.manifest.meta,
    })
}

pub(crate) fn unseal_manifest_entries(
    root: &Path,
    entries: &[SealedFileEntry],
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    progress: Option<&ProgressTracker>,
) -> VaultResult<()> {
    if let Some(p) = progress {
        p.files_total.store(entries.len() as u64, Ordering::Relaxed);
        let total_head: u64 = entries.iter().map(|f| f.head_len as u64).sum();
        p.bytes_total.store(total_head, Ordering::Relaxed);
    }

    for (idx, entry) in entries.iter().enumerate() {
        let cancel_or_err = if progress.is_some_and(ProgressTracker::wait_while_paused) {
            Some(VaultError::Cancelled)
        } else {
            validate_rel_path(&entry.rel_path)
                .and_then(|rel| {
                    unseal_file_header(
                        &root.join(rel),
                        entry.head_len,
                        &entry.tag,
                        dek,
                        prefix,
                        entry.file_index,
                    )
                })
                .err()
        };
        if let Some(err) = cancel_or_err {
            for prev in &entries[..idx] {
                if let Ok(prev_rel) = validate_rel_path(&prev.rel_path) {
                    let _ = seal_file_header(
                        &root.join(prev_rel),
                        prev.head_len,
                        dek,
                        prefix,
                        prev.file_index,
                    );
                }
            }
            return Err(err);
        }
        if let Some(p) = progress {
            p.files_done.fetch_add(1, Ordering::Relaxed);
            p.bytes_done
                .fetch_add(entry.head_len as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

pub fn is_drive_root(path: &Path) -> bool {
    path.is_dir() && path.parent().is_none()
}

pub fn is_os_drive(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let norm = |p: &Path| -> Option<String> {
            let s = p.to_string_lossy();
            let trimmed = s.trim_start_matches(r"\\?\");
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' {
                Some(trimmed[..2].to_ascii_uppercase())
            } else {
                None
            }
        };
        let Some(target_drive) = norm(path) else {
            return false;
        };
        let sys_drive = std::env::var_os("SystemDrive").and_then(|v| norm(Path::new(&v)));
        let win_drive = std::env::var_os("WINDIR").and_then(|v| norm(Path::new(&v)));
        sys_drive.as_ref() == Some(&target_drive) || win_drive.as_ref() == Some(&target_drive)
    }
    #[cfg(not(target_os = "windows"))]
    {
        path == Path::new("/")
    }
}

pub fn lock_drive_root(
    drive_root: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<SealedLockOutput> {
    if is_os_drive(drive_root) {
        return Err(VaultError::InvalidPath(
            "refusing to lock the operating system drive".to_owned(),
        ));
    }
    lock_drive_contents(drive_root, vault_path, opts, progress)
}

fn lock_drive_contents(
    drive_root: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<SealedLockOutput> {
    if !matches!(opts.mode, LockMode::QuickHeader | LockMode::ShieldAcl) {
        return Err(VaultError::InvalidFormat);
    }

    let stealth_root = drive_root.join(SEALED_STORAGE_DIR);
    let store_id = random_id()?;
    let storage_dir = stealth_root.join(&store_id);
    let data_path = storage_dir.join(DATA_SUBDIR);
    fs::create_dir_all(&data_path)?;

    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    for entry in fs::read_dir(drive_root)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if is_reserved_drive_entry(&src_path, &name) {
            continue;
        }
        let dest = data_path.join(&name);
        if let Err(err) = fs::rename(&src_path, &dest) {
            for (orig, moved_path) in moved.into_iter().rev() {
                let _ = fs::rename(moved_path, orig);
            }
            let _ = fs::remove_dir_all(&storage_dir);
            return Err(VaultError::Io(err));
        }
        moved.push((src_path, dest));
    }

    if moved.is_empty() {
        let _ = fs::remove_dir_all(&storage_dir);
        return Err(VaultError::InvalidPath(
            "no lockable files or folders found on this drive".to_owned(),
        ));
    }

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let stream_nonce_prefix = random_bytes::<8>()?;
    let sealed_files = if opts.mode == LockMode::QuickHeader {
        match seal_headers_in_dir(
            &data_path,
            &dek,
            &stream_nonce_prefix,
            opts.quick_header_bytes,
            progress,
        ) {
            Ok(files) => files,
            Err(err) => {
                for (orig, moved_path) in moved.into_iter().rev() {
                    let _ = fs::rename(moved_path, orig);
                }
                let _ = fs::remove_dir_all(&storage_dir);
                return Err(err);
            }
        }
    } else {
        Vec::new()
    };

    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = SealedManifest {
        meta: SecretMetadata {
            original_name: "Drive".to_owned(),
            item_kind: ItemKind::Bundle,
            payload_size: 0,
            created_at_unix,
            vault_store_id: Some(store_id.clone()),
        },
        store_id,
        files: sealed_files,
        drive_root: true,
        in_place: false,
        drive_subdirs: Vec::new(),
    };

    let write_res = write_stub_file(vault_path, &manifest, &dek, stream_nonce_prefix, opts);
    let Ok(recovery_key) = write_res else {
        rollback_headers(&data_path, &dek, &stream_nonce_prefix, &manifest.files);
        for (orig, moved_path) in moved.into_iter().rev() {
            let _ = fs::rename(moved_path, orig);
        }
        let _ = fs::remove_dir_all(&storage_dir);
        return Err(write_res.err().unwrap_or(VaultError::InvalidFormat));
    };

    Ok(SealedLockOutput {
        lock_result: LockResult {
            vault_path: vault_path.to_path_buf(),
            recovery_key,
        },
        storage_dir,
        stealth_root,
    })
}

pub(crate) fn seal_headers_in_dir(
    data_path: &Path,
    dek: &[u8; KEY_LEN],
    stream_nonce_prefix: &[u8; 8],
    quick_header_bytes: u64,
    progress: Option<&ProgressTracker>,
) -> VaultResult<Vec<SealedFileEntry>> {
    let targets = collect_files(data_path)?;
    if let Some(p) = progress {
        p.files_total.store(targets.len() as u64, Ordering::Relaxed);
        let total_head: u64 = targets
            .iter()
            .map(|(_, len)| (*len).min(quick_header_bytes))
            .sum();
        p.bytes_total.store(total_head, Ordering::Relaxed);
    }

    let mut sealed_files = Vec::with_capacity(targets.len());
    for (idx, (rel_path, file_len)) in targets.into_iter().enumerate() {
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            rollback_headers(data_path, dek, stream_nonce_prefix, &sealed_files);
            return Err(VaultError::Cancelled);
        }
        let file_index = u32::try_from(idx).map_err(|_| VaultError::ChunkCounterOverflow)?;
        let full_path = data_path.join(&rel_path);
        let head_len = file_len.min(quick_header_bytes) as usize;
        let tag = match seal_file_header(&full_path, head_len, dek, stream_nonce_prefix, file_index)
        {
            Ok(t) => t,
            Err(err) => {
                rollback_headers(data_path, dek, stream_nonce_prefix, &sealed_files);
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
    Ok(sealed_files)
}

pub(crate) fn is_reserved_drive_entry(path: &Path, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "system volume information"
            | "$recycle.bin"
            | "recovery"
            | "config.msi"
            | "pagefile.sys"
            | "hiberfil.sys"
            | "swapfile.sys"
            | "dumpstack.log.tmp"
            | "bootmgr"
            | "bootnxt"
            | ".vaultforge-data"
            | ".spotlight-v100"
            | ".trashes"
            | ".fseventsd"
            | ".temporaryitems"
            | "lost+found"
    ) {
        return true;
    }
    if lower.starts_with("vaultforge") && lower.ends_with(".exe") {
        return true;
    }
    path.is_file() && crate::engine::is_vault_file(path)
}

pub(crate) fn write_stub_file(
    vault_path: &Path,
    manifest: &SealedManifest,
    dek: &[u8; KEY_LEN],
    stream_nonce_prefix: [u8; 8],
    opts: &LockOptions<'_>,
) -> VaultResult<Option<Zeroizing<String>>> {
    let spec = HeaderBuildSpec {
        mode: opts.mode,
        kdf: opts.kdf,
        // Sentinel chunk_size = 0 distinguishes a sealed stub from legacy v1 QuickHeader files.
        chunk_size: 0,
        quick_header_bytes: opts.quick_header_bytes,
        stream_nonce_prefix,
        password: opts.password,
        create_recovery_key: opts.create_recovery_key,
        fixed_recovery_key: opts.fixed_recovery_key,
    };
    let (header, recovery_key) = seal_public_header(dek, spec, manifest, stub_aad)?;

    let mut file = File::create(vault_path)?;
    write_header(&mut file, &header)?;
    file.flush()?;
    file.sync_all()?;
    Ok(recovery_key)
}

pub(crate) fn read_stub(
    vault_path: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<(PublicHeader, SealedManifest, Zeroizing<[u8; KEY_LEN]>)> {
    let mut reader = BufReader::new(File::open(vault_path)?);
    let (header, _) = read_header(&mut reader)?;
    if header.mode != LockMode::ShieldAcl
        && !(header.mode == LockMode::QuickHeader && header.chunk_size == 0)
    {
        return Err(VaultError::InvalidFormat);
    }

    let dek = unlock_header_dek(&header, secret)?;
    let plain = decrypt_bytes(
        &dek,
        &header.meta_nonce,
        &header.encrypted_meta,
        &stub_aad(&header),
    )?;
    let manifest: SealedManifest = serde_json::from_slice(&plain)?;
    Ok((header, manifest, dek))
}

pub(crate) fn seal_file_header(
    path: &Path,
    head_len: usize,
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    file_index: u32,
) -> VaultResult<[u8; TAG_LEN]> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        file.read_exact(&mut head)?;
    }
    let nonce = derive_chunk_nonce(prefix, file_index);
    let sealed = encrypt_bytes(dek, &nonce, &head, &file_index.to_le_bytes())?;
    if head_len > 0 {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&sealed[..head_len])?;
    }
    file.flush()?;
    file.sync_all()?;
    let tag: [u8; TAG_LEN] = sealed[head_len..]
        .try_into()
        .map_err(|_| VaultError::InvalidFormat)?;
    Ok(tag)
}

pub(crate) fn unseal_file_header(
    path: &Path,
    head_len: usize,
    tag: &[u8; TAG_LEN],
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    file_index: u32,
) -> VaultResult<()> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut sealed = vec![0u8; head_len + TAG_LEN];
    if head_len > 0 {
        file.read_exact(&mut sealed[..head_len])?;
    }
    sealed[head_len..].copy_from_slice(tag);
    let nonce = derive_chunk_nonce(prefix, file_index);
    let plain = decrypt_bytes(dek, &nonce, &sealed, &file_index.to_le_bytes())?;
    if head_len > 0 {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&plain)?;
    }
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn rollback_headers(
    data_path: &Path,
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    entries: &[SealedFileEntry],
) {
    for entry in entries {
        if let Ok(rel) = validate_rel_path(&entry.rel_path) {
            let _ = unseal_file_header(
                &data_path.join(rel),
                entry.head_len,
                &entry.tag,
                dek,
                prefix,
                entry.file_index,
            );
        }
    }
}

fn collect_files(root: &Path) -> VaultResult<Vec<(String, u64)>> {
    let mut out = Vec::new();
    let meta = fs::symlink_metadata(root)?;
    if meta.is_file() {
        out.push((String::new(), meta.len()));
        return Ok(out);
    }
    walk_dir(root, "", &mut out)?;
    Ok(out)
}

fn walk_dir(dir: &Path, prefix: &str, out: &mut Vec<(String, u64)>) -> VaultResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| VaultError::InvalidPath(path.display().to_string()))?;
        if name.eq_ignore_ascii_case("desktop.ini")
            || name.eq_ignore_ascii_case(".vaultforge-desktop.ini.bak")
            || name.eq_ignore_ascii_case(crate::format::FOLDER_META_FILE)
        {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            walk_dir(&path, &rel, out)?;
        } else if meta.is_file() {
            out.push((rel, meta.len()));
        }
    }
    Ok(())
}

pub(crate) fn validate_rel_path(raw: &str) -> VaultResult<PathBuf> {
    if raw.is_empty() {
        return Ok(PathBuf::new());
    }
    if raw.contains('\0') {
        return Err(VaultError::InvalidFormat);
    }
    let mut safe = PathBuf::new();
    for seg in raw.split('/') {
        let p = Path::new(seg);
        match p.components().next() {
            Some(Component::Normal(n)) if p.components().count() == 1 => safe.push(n),
            _ => return Err(VaultError::InvalidFormat),
        }
    }
    Ok(safe)
}

fn stub_aad(header: &PublicHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&MAGIC);
    aad.push(match header.mode {
        LockMode::FullStream => 1,
        LockMode::QuickHeader => 2,
        LockMode::ShieldAcl => 3,
    });
    aad.extend_from_slice(&header.stream_nonce_prefix);
    aad.extend_from_slice(&header.password_slot.salt);
    aad.push(u8::from(header.recovery_slot.is_some()));
    aad
}

pub(crate) fn random_id() -> VaultResult<String> {
    Ok(crate::crypto::hex_encode(&random_bytes::<8>()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;

    fn opts(mode: LockMode) -> LockOptions<'static> {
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
        }
    }

    fn temp_dir(tag: &str) -> VaultResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!("vf-sealed-{tag}-{}", random_id()?));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn quick_sealed_folder_round_trip() -> VaultResult<()> {
        let dir = temp_dir("quick")?;
        let folder = dir.join("photos");
        fs::create_dir_all(folder.join("2026"))?;
        fs::write(folder.join("2026/a.bin"), vec![7u8; 120])?;

        let stub = dir.join("photos.vfg");
        let progress = ProgressTracker::new();
        lock_sealed_path(
            &folder,
            &stub,
            &opts(LockMode::QuickHeader),
            Some(&progress),
        )?;
        assert!(!folder.exists());
        assert!(stub.exists());
        assert_eq!(progress.files_done.load(Ordering::Relaxed), 1);

        let unlocked = unlock_sealed_path(&stub, &dir, UnlockSecret::Password("pw"), None)?;
        assert!(!stub.exists());
        assert_eq!(
            fs::read(unlocked.restored_path.join("2026/a.bin"))?,
            vec![7u8; 120]
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn shield_acl_folder_round_trip() -> VaultResult<()> {
        let dir = temp_dir("shield")?;
        let folder = dir.join("work");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("doc.txt"), b"zero-copy shield")?;

        let stub = dir.join("work.vfg");
        lock_sealed_path(&folder, &stub, &opts(LockMode::ShieldAcl), None)?;
        assert!(!folder.exists());
        assert!(stub.exists());

        let unlocked = unlock_sealed_path(&stub, &dir, UnlockSecret::Password("pw"), None)?;
        assert_eq!(
            fs::read(unlocked.restored_path.join("doc.txt"))?,
            b"zero-copy shield"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn drive_contents_skips_system_entries_and_restores_cleanly() -> VaultResult<()> {
        let dir = temp_dir("drive")?;
        fs::create_dir_all(dir.join("System Volume Information"))?;
        fs::create_dir_all(dir.join("$RECYCLE.BIN"))?;
        fs::create_dir_all(dir.join("Work"))?;
        fs::write(dir.join("Work/notes.txt"), b"drive secret")?;
        fs::write(dir.join("photo.jpg"), vec![9u8; 64])?;

        let stub = dir.join("Drive.vfg");
        lock_drive_contents(&dir, &stub, &opts(LockMode::QuickHeader), None)?;
        assert!(dir.join("System Volume Information").exists());
        assert!(dir.join("$RECYCLE.BIN").exists());
        assert!(!dir.join("Work").exists());
        assert!(!dir.join("photo.jpg").exists());
        assert!(stub.exists());

        unlock_sealed_path(&stub, &dir, UnlockSecret::Password("pw"), None)?;
        assert_eq!(fs::read(dir.join("Work/notes.txt"))?, b"drive secret");
        assert_eq!(fs::read(dir.join("photo.jpg"))?, vec![9u8; 64]);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
