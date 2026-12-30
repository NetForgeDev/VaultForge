use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::archive;
use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes, random_bytes};
use crate::error::{VaultError, VaultResult};
use crate::format::{
    DEFAULT_CHUNK_SIZE, DEFAULT_QUICK_HEADER_BYTES, ItemKind, KdfParams, LockMode, MAGIC,
    PublicHeader, QUICK_FOOTER_MAGIC, QUICK_FOOTER_TRAILER_LEN, SecretMetadata, has_magic,
    has_quick_footer_magic, read_header, write_header,
};
use crate::header_ops::{
    HeaderBuildSpec, decrypt_header_meta, sanitize_file_name, seal_public_header,
    temp_sibling_path, unix_now_secs, unlock_header_dek,
};

const TAG_LEN: usize = 16;

pub struct LockOptions<'a> {
    pub password: &'a str,
    pub mode: LockMode,
    pub create_recovery_key: bool,
    pub kdf: KdfParams,
    pub remove_source: bool,
    pub chunk_size: usize,
    pub quick_header_bytes: u64,
    pub fixed_recovery_key: Option<&'a str>,
}

impl<'a> LockOptions<'a> {
    pub fn standard(password: &'a str) -> Self {
        Self {
            password,
            mode: LockMode::FullStream,
            create_recovery_key: true,
            kdf: KdfParams::default(),
            remove_source: false,
            chunk_size: DEFAULT_CHUNK_SIZE,
            quick_header_bytes: DEFAULT_QUICK_HEADER_BYTES,
            fixed_recovery_key: None,
        }
    }
}

pub enum UnlockSecret<'a> {
    Password(&'a str),
    RecoveryKey(&'a str),
}

pub struct LockResult {
    pub vault_path: PathBuf,
    pub recovery_key: Option<Zeroizing<String>>,
}

pub struct UnlockResult {
    pub restored_path: PathBuf,
    pub metadata: SecretMetadata,
}

/// Resolves a file, locked folder, or locked drive root (`Drive.vfg`) to its unlock target.
pub fn resolve_vault_target(path: &Path) -> Option<PathBuf> {
    if is_vault_file(path) {
        return Some(path.to_path_buf());
    }
    // Single-file Shield Lock on NTFS denies read access; still recognize locked .vfg containers.
    let is_vfg_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(crate::format::VAULT_EXTENSION));
    if is_vfg_ext
        && fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
        && let Err(err) = File::open(path)
        && err.kind() == io::ErrorKind::PermissionDenied
    {
        return Some(path.to_path_buf());
    }
    if crate::sealed::is_drive_root(path) {
        let stub = path.join("Drive.vfg");
        if stub.is_file() && is_vault_file(&stub) {
            return Some(stub);
        }
    }
    None
}

pub fn is_vault_file(path: &Path) -> bool {
    if crate::shield::is_locked_folder(path) {
        return true;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; MAGIC.len()];
    if file.read_exact(&mut magic).is_ok() && has_magic(&magic) {
        return true;
    }
    if crate::inplace_full::is_full_in_place_footer(path) || crate::shield::is_shield_footer(path) {
        return true;
    }
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < QUICK_FOOTER_TRAILER_LEN as u64 {
        return false;
    }
    if file
        .seek(SeekFrom::End(-(QUICK_FOOTER_MAGIC.len() as i64)))
        .is_err()
    {
        return false;
    }
    let mut tail = [0u8; QUICK_FOOTER_MAGIC.len()];
    file.read_exact(&mut tail).is_ok() && has_quick_footer_magic(&tail)
}

pub fn lock_path(
    source: &Path,
    vault_path: &Path,
    opts: &LockOptions<'_>,
) -> VaultResult<LockResult> {
    let meta = fs::symlink_metadata(source)?;
    if meta.is_dir() {
        return lock_bundle(&[source], vault_path, ItemKind::Directory, opts);
    }
    if !meta.is_file() {
        return Err(VaultError::InvalidPath(format!(
            "unsupported source type: {}",
            source.display()
        )));
    }

    // Delegate before build_header so Argon2id is not derived twice and discarded.
    if opts.mode == LockMode::FullStream && opts.remove_source {
        return crate::inplace_full::lock_file_in_place(source, vault_path, opts, None);
    }

    let original_name = file_name_utf8(source)?;
    let payload_size = meta.len();
    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let (header, recovery_key) =
        build_header(&dek, original_name, ItemKind::File, payload_size, opts)?;

    // In-place QuickHeader: encrypt only the leading chunk and append a tiny footer (zero body copy).
    if opts.mode == LockMode::QuickHeader && opts.remove_source {
        lock_quick_in_place(
            source,
            vault_path,
            &header,
            &dek,
            payload_size,
            opts.quick_header_bytes,
        )?;
        return Ok(LockResult {
            vault_path: vault_path.to_path_buf(),
            recovery_key,
        });
    }

    let temp_path = temp_sibling_path(vault_path);
    let result = (|| -> VaultResult<()> {
        let mut out = BufWriter::new(File::create(&temp_path)?);
        write_header(&mut out, &header)?;

        let mut input = BufReader::new(File::open(source)?);
        match opts.mode {
            LockMode::ShieldAcl => return Err(VaultError::InvalidFormat),
            LockMode::FullStream => {
                let mut enc = ChunkedEncryptWriter::new(
                    out,
                    &dek,
                    header.stream_nonce_prefix,
                    opts.chunk_size,
                );
                io::copy(&mut input, &mut enc)?;
                let mut out = enc.finish()?;
                out.flush()?;
                out.get_ref().sync_all()?;
            }
            LockMode::QuickHeader => {
                let head_limit = payload_size.min(opts.quick_header_bytes);
                let mut head = Vec::with_capacity(head_limit as usize);
                input.by_ref().take(head_limit).read_to_end(&mut head)?;
                let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, 0);
                let sealed = encrypt_bytes(&dek, &nonce, &head, &chunk_aad(0, true))?;
                out.write_all(&(sealed.len() as u64).to_le_bytes())?;
                out.write_all(&sealed)?;
                io::copy(&mut input, &mut out)?;
                out.flush()?;
                out.get_ref().sync_all()?;
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    fs::rename(&temp_path, vault_path)?;
    if opts.remove_source {
        fs::remove_file(source)?;
    }
    Ok(LockResult {
        vault_path: vault_path.to_path_buf(),
        recovery_key,
    })
}

pub fn lock_bundle(
    sources: &[&Path],
    vault_path: &Path,
    kind: ItemKind,
    opts: &LockOptions<'_>,
) -> VaultResult<LockResult> {
    lock_bundle_with_progress(sources, vault_path, kind, opts, None)
}

pub fn lock_bundle_with_progress(
    sources: &[&Path],
    vault_path: &Path,
    kind: ItemKind,
    opts: &LockOptions<'_>,
    progress: Option<&crate::sealed::ProgressTracker>,
) -> VaultResult<LockResult> {
    let effective_opts = LockOptions {
        password: opts.password,
        mode: LockMode::FullStream,
        create_recovery_key: opts.create_recovery_key,
        kdf: opts.kdf,
        remove_source: opts.remove_source,
        chunk_size: opts.chunk_size,
        quick_header_bytes: opts.quick_header_bytes,
        fixed_recovery_key: opts.fixed_recovery_key,
    };

    let display_name = match (kind, sources) {
        (ItemKind::Directory, [single]) => file_name_utf8(single)?,
        _ => file_name_utf8(vault_path)?,
    };

    let dek = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let (header, recovery_key) =
        build_header(&dek, display_name.clone(), kind, 0, &effective_opts)?;

    // Stage a single directory via atomic rename before packing so no file can be added/deleted mid-lock.
    let staged_dir = if effective_opts.remove_source
        && kind == ItemKind::Directory
        && let [single] = sources
    {
        let mut name = single.file_name().unwrap_or_default().to_os_string();
        let id = random_bytes::<4>()?;
        name.push(format!(
            ".{:02x}{:02x}{:02x}{:02x}.vfglock",
            id[0], id[1], id[2], id[3]
        ));
        let staged = single.with_file_name(name);
        fs::rename(single, &staged)?;
        Some(((*single).to_path_buf(), staged))
    } else {
        None
    };

    let pack_sources: Vec<PathBuf> = match &staged_dir {
        Some((_, staged)) => vec![staged.clone()],
        None => sources.iter().map(|p| (*p).to_path_buf()).collect(),
    };
    let pack_refs: Vec<&Path> = pack_sources.iter().map(PathBuf::as_path).collect();
    // Preserve the original directory name inside the archive instead of the `.vfglock` staging name.
    let pack_root_name = staged_dir.as_ref().map(|_| display_name.as_str());

    let temp_path = temp_sibling_path(vault_path);
    let result = (|| -> VaultResult<()> {
        let mut out = BufWriter::new(File::create(&temp_path)?);
        write_header(&mut out, &header)?;

        let mut enc = ChunkedEncryptWriter::new(
            out,
            &dek,
            header.stream_nonce_prefix,
            effective_opts.chunk_size,
        );
        archive::pack_paths_with_root_name(&pack_refs, pack_root_name, &mut enc, progress)?;
        let mut out = enc.finish()?;
        out.flush()?;
        out.get_ref().sync_all()?;
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&temp_path);
        if let Some((orig, staged)) = staged_dir {
            let _ = fs::rename(staged, orig);
        }
        return Err(err);
    }

    fs::rename(&temp_path, vault_path)?;
    if effective_opts.remove_source {
        if let Some((_, staged)) = staged_dir {
            fs::remove_dir_all(staged)?;
        } else {
            for src in sources {
                if src.is_dir() {
                    fs::remove_dir_all(src)?;
                } else {
                    fs::remove_file(src)?;
                }
            }
        }
    }
    Ok(LockResult {
        vault_path: vault_path.to_path_buf(),
        recovery_key,
    })
}

pub fn inspect_vault(
    vault_path: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<(PublicHeader, SecretMetadata)> {
    let (header, _) = read_any_header(vault_path)?;
    let dek = unlock_dek(&header, secret)?;
    let meta = decrypt_metadata(&header, &dek)?;
    Ok((header, meta))
}

pub fn unlock_vault(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<UnlockResult> {
    unlock_vault_with_options(vault_path, dest_dir, secret, false)
}

pub fn unlock_vault_with_options(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    remove_vault: bool,
) -> VaultResult<UnlockResult> {
    unlock_vault_with_progress(vault_path, dest_dir, secret, remove_vault, None)
}

pub fn unlock_vault_with_progress(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    remove_vault: bool,
    progress: Option<&crate::sealed::ProgressTracker>,
) -> VaultResult<UnlockResult> {
    if crate::shield::is_locked_folder(vault_path)
        || vault_path
            .file_name()
            .is_some_and(|n| n == crate::format::FOLDER_META_FILE)
    {
        return crate::shield::unlock_folder_in_place(vault_path, secret, progress);
    }
    if crate::shield::is_shield_footer(vault_path) {
        return crate::shield::unlock_shield_file_in_place(
            vault_path,
            dest_dir,
            secret,
            remove_vault,
        );
    }
    if is_quick_v2_footer(vault_path)? {
        return unlock_quick_in_place(vault_path, dest_dir, secret, remove_vault);
    }
    if crate::sealed::is_sealed_stub(vault_path) {
        let stub = crate::sealed::open_sealed_stub(vault_path, secret)?;
        if stub.is_in_place() && stub.is_drive_root() {
            return crate::shield::unlock_opened_drive_in_place(stub, progress);
        }
        return crate::sealed::unlock_opened_sealed_stub(stub, dest_dir, progress);
    }
    if crate::inplace_full::is_full_in_place_footer(vault_path) {
        return crate::inplace_full::unlock_file_in_place(
            vault_path,
            dest_dir,
            secret,
            remove_vault,
            progress,
        );
    }

    let mut reader = BufReader::new(File::open(vault_path)?);
    let (header, _) = read_header(&mut reader)?;
    let dek = unlock_dek(&header, secret)?;
    let meta = decrypt_metadata(&header, &dek)?;

    fs::create_dir_all(dest_dir)?;
    match meta.item_kind {
        ItemKind::File => {
            let safe_name = sanitize_file_name(&meta.original_name)?;
            let restored_path = unique_restored_path(dest_dir, safe_name);
            let temp_path = temp_sibling_path(&restored_path);

            let res = (|| -> VaultResult<()> {
                let mut out = BufWriter::new(File::create(&temp_path)?);
                match header.mode {
                    LockMode::ShieldAcl => return Err(VaultError::InvalidFormat),
                    LockMode::FullStream => {
                        let mut dec = ChunkedDecryptReader::new(
                            reader,
                            &dek,
                            header.stream_nonce_prefix,
                            header.chunk_size as usize,
                        );
                        io::copy(&mut dec, &mut out).map_err(|e| dec.take_error(e))?;
                    }
                    LockMode::QuickHeader => {
                        let mut len_buf = [0u8; 8];
                        reader
                            .read_exact(&mut len_buf)
                            .map_err(|_| VaultError::InvalidFormat)?;
                        let sealed_len = u64::from_le_bytes(len_buf);
                        let max_sealed = header.quick_header_bytes.saturating_add(TAG_LEN as u64);
                        if sealed_len > max_sealed {
                            return Err(VaultError::InvalidFormat);
                        }
                        let mut sealed = vec![0u8; sealed_len as usize];
                        reader
                            .read_exact(&mut sealed)
                            .map_err(|_| VaultError::AuthenticationFailed)?;
                        let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, 0);
                        let plain_head = decrypt_bytes(&dek, &nonce, &sealed, &chunk_aad(0, true))?;
                        out.write_all(&plain_head)?;
                        io::copy(&mut reader, &mut out)?;
                    }
                }
                out.flush()?;
                out.get_ref().sync_all()?;
                Ok(())
            })();

            if let Err(err) = res {
                let _ = fs::remove_file(&temp_path);
                return Err(err);
            }
            fs::rename(&temp_path, &restored_path)?;
            if remove_vault {
                fs::remove_file(vault_path)?;
            }
            Ok(UnlockResult {
                restored_path,
                metadata: meta,
            })
        }
        ItemKind::Directory | ItemKind::Bundle => {
            let mut dec = ChunkedDecryptReader::new(
                reader,
                &dek,
                header.stream_nonce_prefix,
                header.chunk_size as usize,
            );
            let created_roots =
                archive::unpack_archive_unique_with_progress(&mut dec, dest_dir, progress)
                    .map_err(|e| match e {
                        VaultError::Io(io_err) => dec.take_error(io_err),
                        other => other,
                    })?;
            drop(dec);
            if remove_vault {
                fs::remove_file(vault_path)?;
            }
            let restored_path = if meta.item_kind == ItemKind::Directory {
                match created_roots.into_iter().next() {
                    Some(p) => p,
                    None => dest_dir.join(sanitize_file_name(&meta.original_name)?),
                }
            } else {
                dest_dir.to_path_buf()
            };
            Ok(UnlockResult {
                restored_path,
                metadata: meta,
            })
        }
    }
}

fn lock_quick_in_place(
    source: &Path,
    vault_path: &Path,
    header: &PublicHeader,
    dek: &[u8; KEY_LEN],
    payload_size: u64,
    quick_header_bytes: u64,
) -> VaultResult<()> {
    let head_len = payload_size.min(quick_header_bytes) as usize;
    let mut file = fs::OpenOptions::new().read(true).write(true).open(source)?;
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        file.read_exact(&mut head)?;
    }

    let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, 0);
    let sealed = encrypt_bytes(dek, &nonce, &head, &chunk_aad(0, true))?;
    if sealed.len() != head_len + TAG_LEN {
        return Err(VaultError::InvalidFormat);
    }

    // Overwrite only the leading header bytes in-place, leaving multi-GB body untouched.
    if head_len > 0 {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&sealed[..head_len])?;
    }

    let mut footer = Vec::with_capacity(512);
    write_header(&mut footer, header)?;
    footer.extend_from_slice(&sealed[head_len..]);
    let footer_len = u32::try_from(footer.len()).map_err(|_| VaultError::InvalidFormat)?;
    footer.extend_from_slice(&footer_len.to_le_bytes());
    footer.extend_from_slice(&QUICK_FOOTER_MAGIC);

    file.seek(SeekFrom::End(0))?;
    file.write_all(&footer)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    if source != vault_path {
        fs::rename(source, vault_path)?;
    }
    Ok(())
}

fn unlock_quick_in_place(
    vault_path: &Path,
    dest_dir: &Path,
    secret: UnlockSecret<'_>,
    remove_vault: bool,
) -> VaultResult<UnlockResult> {
    let (header, tag, payload_len) = read_quick_footer(vault_path)?;
    let dek = unlock_dek(&header, secret)?;
    let meta = decrypt_metadata(&header, &dek)?;
    if meta.payload_size != payload_len {
        return Err(VaultError::AuthenticationFailed);
    }

    let head_len = payload_len.min(header.quick_header_bytes) as usize;
    let mut src_file = fs::OpenOptions::new()
        .read(true)
        .write(remove_vault)
        .open(vault_path)?;
    let mut sealed = vec![0u8; head_len + TAG_LEN];
    if head_len > 0 {
        src_file.read_exact(&mut sealed[..head_len])?;
    }
    sealed[head_len..].copy_from_slice(&tag);

    let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, 0);
    let plain_head = decrypt_bytes(&dek, &nonce, &sealed, &chunk_aad(0, true))?;

    fs::create_dir_all(dest_dir)?;
    let safe_name = sanitize_file_name(&meta.original_name)?;
    let restored_path = unique_restored_path(dest_dir, safe_name);

    if remove_vault {
        if head_len > 0 {
            src_file.seek(SeekFrom::Start(0))?;
            src_file.write_all(&plain_head)?;
        }
        src_file.set_len(payload_len)?;
        src_file.flush()?;
        src_file.sync_all()?;
        drop(src_file);
        if vault_path != restored_path {
            fs::rename(vault_path, &restored_path)?;
        }
    } else {
        let mut out = BufWriter::new(File::create(&restored_path)?);
        out.write_all(&plain_head)?;
        let tail_len = payload_len.saturating_sub(head_len as u64);
        io::copy(
            &mut io::Read::by_ref(&mut src_file).take(tail_len),
            &mut out,
        )?;
        out.flush()?;
        out.get_ref().sync_all()?;
    }

    Ok(UnlockResult {
        restored_path,
        metadata: meta,
    })
}

fn is_quick_v2_footer(path: &Path) -> VaultResult<bool> {
    Ok(crate::header_ops::has_footer_magic(
        path,
        &QUICK_FOOTER_MAGIC,
        QUICK_FOOTER_TRAILER_LEN,
    ))
}

fn read_quick_footer(path: &Path) -> VaultResult<(PublicHeader, [u8; TAG_LEN], u64)> {
    let (header, rest, payload_len) =
        crate::header_ops::read_footer_parts(path, &QUICK_FOOTER_MAGIC, QUICK_FOOTER_TRAILER_LEN)?;
    let tag: [u8; TAG_LEN] = rest.try_into().map_err(|_| VaultError::InvalidFormat)?;
    Ok((header, tag, payload_len))
}

fn read_any_header(path: &Path) -> VaultResult<(PublicHeader, Vec<u8>)> {
    if is_quick_v2_footer(path)? {
        let (header, _, _) = read_quick_footer(path)?;
        return Ok((header, Vec::new()));
    }
    if crate::inplace_full::is_full_in_place_footer(path) {
        let (header, _, _) = crate::inplace_full::read_full_footer(path)?;
        return Ok((header, Vec::new()));
    }
    if crate::shield::is_shield_footer(path) {
        let (header, _) = crate::shield::read_shield_footer(path)?;
        return Ok((header, Vec::new()));
    }
    if crate::shield::is_locked_folder(path) {
        let mut reader = BufReader::new(File::open(crate::shield::folder_meta_path(path))?);
        return read_header(&mut reader);
    }
    let mut reader = BufReader::new(File::open(path)?);
    read_header(&mut reader)
}

fn build_header(
    dek: &[u8; KEY_LEN],
    original_name: String,
    item_kind: ItemKind,
    payload_size: u64,
    opts: &LockOptions<'_>,
) -> VaultResult<(PublicHeader, Option<Zeroizing<String>>)> {
    if opts.chunk_size == 0 {
        return Err(VaultError::InvalidFormat);
    }
    let meta = SecretMetadata {
        original_name,
        item_kind,
        payload_size,
        created_at_unix: unix_now_secs(),
        vault_store_id: None,
    };
    let spec = HeaderBuildSpec {
        mode: opts.mode,
        kdf: opts.kdf,
        chunk_size: opts.chunk_size as u32,
        quick_header_bytes: opts.quick_header_bytes,
        stream_nonce_prefix: random_bytes::<8>()?,
        password: opts.password,
        create_recovery_key: opts.create_recovery_key,
        fixed_recovery_key: opts.fixed_recovery_key,
    };
    seal_public_header(dek, spec, &meta, metadata_aad)
}

fn unlock_dek(
    header: &PublicHeader,
    secret: UnlockSecret<'_>,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    unlock_header_dek(header, secret)
}

fn decrypt_metadata(header: &PublicHeader, dek: &[u8; KEY_LEN]) -> VaultResult<SecretMetadata> {
    decrypt_header_meta(header, dek, metadata_aad)
}

fn metadata_aad(header: &PublicHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&MAGIC);
    aad.push(match header.mode {
        LockMode::FullStream => 1,
        LockMode::QuickHeader => 2,
        LockMode::ShieldAcl => 3,
    });
    aad.extend_from_slice(&header.chunk_size.to_le_bytes());
    aad.extend_from_slice(&header.quick_header_bytes.to_le_bytes());
    aad.extend_from_slice(&header.stream_nonce_prefix);
    aad.extend_from_slice(&header.password_slot.salt);
    aad.push(u8::from(header.recovery_slot.is_some()));
    aad
}

fn chunk_aad(index: u32, is_final: bool) -> [u8; 5] {
    let mut aad = [0u8; 5];
    aad[..4].copy_from_slice(&index.to_le_bytes());
    aad[4] = u8::from(is_final);
    aad
}

fn file_name_utf8(path: &Path) -> VaultResult<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| VaultError::InvalidPath(path.display().to_string()))
}

pub(crate) fn unique_restored_path(dest_dir: &Path, name: &str) -> PathBuf {
    let base = dest_dir.join(name);
    if !base.exists() {
        return base;
    }
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let ext = path.extension().and_then(|e| e.to_str());
    for n in 1..10_000 {
        let candidate_name = match ext {
            Some(ext) => format!("{stem} ({n}).{ext}"),
            None => format!("{stem} ({n})"),
        };
        let candidate = dest_dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    base
}

struct ChunkedEncryptWriter<W: Write> {
    inner: W,
    dek: Zeroizing<[u8; KEY_LEN]>,
    prefix: [u8; 8],
    chunk_size: usize,
    chunk_index: u32,
    buf: Vec<u8>,
}

impl<W: Write> ChunkedEncryptWriter<W> {
    fn new(inner: W, dek: &[u8; KEY_LEN], prefix: [u8; 8], chunk_size: usize) -> Self {
        Self {
            inner,
            dek: Zeroizing::new(*dek),
            prefix,
            chunk_size,
            chunk_index: 0,
            buf: Vec::with_capacity(chunk_size),
        }
    }

    fn flush_chunk(&mut self, len: usize, is_final: bool) -> VaultResult<()> {
        let nonce = derive_chunk_nonce(&self.prefix, self.chunk_index);
        let ct = encrypt_bytes(
            &self.dek,
            &nonce,
            &self.buf[..len],
            &chunk_aad(self.chunk_index, is_final),
        )?;
        let ct_len = u32::try_from(ct.len()).map_err(|_| VaultError::InvalidFormat)?;
        self.inner.write_all(&ct_len.to_le_bytes())?;
        self.inner.write_all(&[u8::from(is_final)])?;
        self.inner.write_all(&ct)?;
        self.buf.drain(..len);
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(VaultError::ChunkCounterOverflow)?;
        Ok(())
    }

    fn finish(mut self) -> VaultResult<W> {
        // Keep one final authenticated frame even for 0-byte payloads.
        while self.buf.len() > self.chunk_size {
            self.flush_chunk(self.chunk_size, false)?;
        }
        let remaining = self.buf.len();
        self.flush_chunk(remaining, true)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChunkedEncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        // Strictly greater than chunk_size so the last frame is emitted with is_final = true.
        while self.buf.len() > self.chunk_size {
            self.flush_chunk(self.chunk_size, false)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ChunkedDecryptReader<R: Read> {
    inner: R,
    dek: Zeroizing<[u8; KEY_LEN]>,
    prefix: [u8; 8],
    max_ct_len: usize,
    chunk_index: u32,
    current: Zeroizing<Vec<u8>>,
    pos: usize,
    finished: bool,
    last_err: Option<VaultError>,
}

impl<R: Read> ChunkedDecryptReader<R> {
    fn new(inner: R, dek: &[u8; KEY_LEN], prefix: [u8; 8], chunk_size: usize) -> Self {
        Self {
            inner,
            dek: Zeroizing::new(*dek),
            prefix,
            max_ct_len: chunk_size.saturating_add(TAG_LEN),
            chunk_index: 0,
            current: Zeroizing::new(Vec::new()),
            pos: 0,
            finished: false,
            last_err: None,
        }
    }

    fn load_next(&mut self) -> VaultResult<()> {
        let mut len_buf = [0u8; 4];
        self.inner
            .read_exact(&mut len_buf)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < TAG_LEN || ct_len > self.max_ct_len {
            return Err(VaultError::InvalidFormat);
        }

        let mut flag = [0u8; 1];
        self.inner
            .read_exact(&mut flag)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let is_final = match flag[0] {
            0 => false,
            1 => true,
            _ => return Err(VaultError::InvalidFormat),
        };

        let mut ct = vec![0u8; ct_len];
        self.inner
            .read_exact(&mut ct)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce = derive_chunk_nonce(&self.prefix, self.chunk_index);
        self.current = decrypt_bytes(
            &self.dek,
            &nonce,
            &ct,
            &chunk_aad(self.chunk_index, is_final),
        )?;
        self.pos = 0;
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(VaultError::ChunkCounterOverflow)?;

        if is_final {
            // Reject any trailing bytes appended after the final authenticated frame.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? != 0 {
                return Err(VaultError::AuthenticationFailed);
            }
            self.finished = true;
        }
        Ok(())
    }

    fn take_error(&mut self, fallback: io::Error) -> VaultError {
        self.last_err.take().unwrap_or(VaultError::Io(fallback))
    }
}

impl<R: Read> Read for ChunkedDecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            if self.finished {
                return Ok(0);
            }
            if let Err(err) = self.load_next() {
                let msg = err.to_string();
                self.last_err = Some(err);
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
        }
        let n = out.len().min(self.current.len() - self.pos);
        out[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_opts(password: &str, mode: LockMode) -> LockOptions<'_> {
        LockOptions {
            password,
            mode,
            create_recovery_key: true,
            kdf: KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            remove_source: false,
            chunk_size: 16,
            quick_header_bytes: 32,
            fixed_recovery_key: None,
        }
    }

    fn unique_temp_dir(label: &str) -> VaultResult<PathBuf> {
        let id = random_bytes::<4>()?;
        let dir = std::env::temp_dir().join(format!(
            "vf-test-{label}-{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3]
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn full_stream_file_round_trip_and_recovery() -> VaultResult<()> {
        let dir = unique_temp_dir("full")?;
        let src = dir.join("secret.txt");
        let payload = b"VaultForge streaming AES-256-GCM test payload across multiple chunks!";
        fs::write(&src, payload)?;

        let vault = dir.join("secret.bin");
        let locked = lock_path(&src, &vault, &test_opts("pw-123", LockMode::FullStream))?;
        assert!(is_vault_file(&vault));

        let out_dir = dir.join("out");
        let unlocked = unlock_vault(&vault, &out_dir, UnlockSecret::Password("pw-123"))?;
        assert_eq!(fs::read(&unlocked.restored_path)?, payload);

        let rk = locked.recovery_key.ok_or(VaultError::InvalidRecoveryKey)?;
        let out_rk = dir.join("out_rk");
        let unlocked_rk = unlock_vault(&vault, &out_rk, UnlockSecret::RecoveryKey(&rk))?;
        assert_eq!(fs::read(&unlocked_rk.restored_path)?, payload);

        assert!(unlock_vault(&vault, &dir.join("bad"), UnlockSecret::Password("nope")).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn detects_tampered_trailing_byte() -> VaultResult<()> {
        let dir = unique_temp_dir("tamper")?;
        let src = dir.join("a.txt");
        fs::write(&src, b"immutable bytes")?;
        let vault = dir.join("a.vfg");
        lock_path(&src, &vault, &test_opts("pw", LockMode::FullStream))?;

        let mut bytes = fs::read(&vault)?;
        bytes.push(0x42);
        fs::write(&vault, bytes)?;
        assert!(unlock_vault(&vault, &dir.join("out"), UnlockSecret::Password("pw")).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quick_header_and_directory_bundle_round_trip() -> VaultResult<()> {
        let dir = unique_temp_dir("quick_dir")?;
        let big = dir.join("movie.bin");
        let data: Vec<u8> = (0u8..120).collect();
        fs::write(&big, &data)?;
        let quick_vault = dir.join("movie.vfg");
        lock_path(&big, &quick_vault, &test_opts("pw", LockMode::QuickHeader))?;
        let unlocked_q = unlock_vault(
            &quick_vault,
            &dir.join("q_out"),
            UnlockSecret::Password("pw"),
        )?;
        assert_eq!(fs::read(&unlocked_q.restored_path)?, data);

        let folder = dir.join("docs");
        fs::create_dir_all(folder.join("sub"))?;
        fs::write(folder.join("sub/note.txt"), b"nested ok")?;
        let dir_vault = dir.join("docs.vfg");
        lock_path(&folder, &dir_vault, &test_opts("pw", LockMode::FullStream))?;
        let unlocked_d =
            unlock_vault(&dir_vault, &dir.join("d_out"), UnlockSecret::Password("pw"))?;
        assert_eq!(
            fs::read(unlocked_d.restored_path.join("sub/note.txt"))?,
            b"nested ok"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quick_in_place_v2_round_trip_and_removes_vault() -> VaultResult<()> {
        let dir = unique_temp_dir("quick_v2")?;
        let src = dir.join("giant.mkv");
        let original: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &original)?;

        let vault = dir.join("giant.mkv.vfg");
        let mut opts = test_opts("fast-pw", LockMode::QuickHeader);
        opts.remove_source = true;
        lock_path(&src, &vault, &opts)?;
        assert!(!src.exists());
        assert!(is_vault_file(&vault));

        // Wrong password must leave the vault untouched.
        assert!(
            unlock_vault_with_options(&vault, &dir, UnlockSecret::Password("bad"), true).is_err()
        );
        assert!(vault.exists());

        let unlocked =
            unlock_vault_with_options(&vault, &dir, UnlockSecret::Password("fast-pw"), true)?;
        assert!(!vault.exists());
        assert_eq!(fs::read(&unlocked.restored_path)?, original);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn full_stream_directory_remove_source_preserves_original_name() -> VaultResult<()> {
        let dir = unique_temp_dir("dir_rm")?;
        let folder = dir.join("MyDocs");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("hello.txt"), b"keep folder name")?;
        let vault = dir.join("MyDocs.vfg");
        let mut opts = test_opts("pw", LockMode::FullStream);
        opts.remove_source = true;

        lock_path(&folder, &vault, &opts)?;
        assert!(!folder.exists());
        let unlocked = unlock_vault(&vault, &dir, UnlockSecret::Password("pw"))?;
        assert_eq!(unlocked.restored_path, dir.join("MyDocs"));
        assert_eq!(
            fs::read(unlocked.restored_path.join("hello.txt"))?,
            b"keep folder name"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
