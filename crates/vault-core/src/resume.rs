use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes};
use crate::engine::{LockResult, UnlockSecret};
use crate::error::{RedactedSecret, VaultError, VaultResult};
use crate::format::{FULL_FOOTER_MAGIC, PublicHeader, read_header, write_header};
use crate::inplace_full::{TAG_LEN, chunk_aad, rollback_encrypted, unlock_dek};
use crate::sealed::ProgressTracker;

pub const RESUME_MAGIC: [u8; 8] = *b"VFGRES1\0";
pub const RESUME_EXTENSION: &str = "vfg-resume";
const OFFSET_COMPLETED: u64 = 24;
const OFFSET_SHADOW_IDX: u64 = 28;
const NO_SHADOW: u32 = u32::MAX;
const MAX_VAULT_PATH_LEN: usize = 8192;

#[derive(Debug, Clone)]
pub struct ResumeSummary {
    pub source_path: PathBuf,
    pub vault_path: PathBuf,
    pub completed_chunks: u32,
    pub total_chunks: u32,
    pub chunk_size: u32,
    pub payload_size: u64,
}

impl ResumeSummary {
    pub fn percent(&self) -> f32 {
        if self.total_chunks == 0 {
            return 100.0;
        }
        ((self.completed_chunks as f32 / self.total_chunks as f32) * 100.0).clamp(0.0, 100.0)
    }
}

pub fn resume_sibling_path(source: &Path) -> PathBuf {
    let mut name = source.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(RESUME_EXTENSION);
    source.with_file_name(name)
}

pub fn inspect_resume(resume_path: &Path) -> VaultResult<ResumeSummary> {
    let (state, _) = read_resume_state(resume_path)?;
    let stem = resume_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(&format!(".{RESUME_EXTENSION}")))
        .ok_or(VaultError::InvalidFormat)?;
    Ok(ResumeSummary {
        source_path: resume_path.with_file_name(stem),
        vault_path: state.vault_path,
        completed_chunks: state.completed_chunks,
        total_chunks: state.num_chunks,
        chunk_size: state.chunk_size,
        payload_size: state.payload_size,
    })
}

pub(crate) struct NewInPlaceLock<'a> {
    pub source: &'a Path,
    pub vault_path: &'a Path,
    pub header: &'a PublicHeader,
    pub dek: &'a [u8; KEY_LEN],
    pub payload_size: u64,
    pub chunk_size: usize,
    pub num_chunks: u32,
    pub recovery_key: Option<Zeroizing<String>>,
    pub progress: Option<&'a ProgressTracker>,
}

pub(crate) fn run_new_in_place_lock(req: NewInPlaceLock<'_>) -> VaultResult<LockResult> {
    let resume_path = resume_sibling_path(req.source);
    let mut journal = ResumeJournal::create(
        &resume_path,
        req.vault_path,
        req.header,
        req.payload_size,
        req.chunk_size as u32,
        req.num_chunks,
    )?;

    if let Some(p) = req.progress {
        p.files_total.store(1, Ordering::Relaxed);
        p.bytes_total.store(req.payload_size, Ordering::Relaxed);
        p.bytes_done.store(0, Ordering::Relaxed);
    }

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(req.source)?;
    let recovery = req.recovery_key.map(RedactedSecret::new);
    let res = encrypt_chunk_range(
        &mut file,
        &mut journal,
        &resume_path,
        req.header,
        req.dek,
        0,
        req.num_chunks,
        req.chunk_size,
        req.payload_size,
        recovery.as_ref(),
        req.progress,
    );
    finalize_or_abort(
        res,
        file,
        journal,
        req.source,
        req.vault_path,
        &resume_path,
        recovery.map(RedactedSecret::into_inner),
        req.progress,
    )
}

pub fn resume_lock_file(
    source: &Path,
    resume_path: &Path,
    secret: UnlockSecret<'_>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<LockResult> {
    let (mut state, _) = read_resume_state(resume_path)?;
    let dek = unlock_dek(&state.header, secret)?;
    let chunk_size = state.chunk_size as usize;
    let payload_size = state.payload_size;
    let meta_len = fs::symlink_metadata(source)?.len();
    if meta_len != payload_size {
        return Err(VaultError::InvalidFormat);
    }

    let mut file = fs::OpenOptions::new().read(true).write(true).open(source)?;
    let mut journal = ResumeJournal::open_existing(resume_path, &state)?;
    recover_shadow_if_needed(&mut file, &mut journal, &mut state, &dek)?;

    if let Some(p) = progress {
        p.files_total.store(1, Ordering::Relaxed);
        p.bytes_total.store(payload_size, Ordering::Relaxed);
        let done_bytes = ((state.completed_chunks as u64) * (chunk_size as u64)).min(payload_size);
        p.bytes_done.store(done_bytes, Ordering::Relaxed);
    }

    let res = encrypt_chunk_range(
        &mut file,
        &mut journal,
        resume_path,
        &state.header,
        &dek,
        state.completed_chunks,
        state.num_chunks,
        chunk_size,
        payload_size,
        None,
        progress,
    );
    let vault_path = state.vault_path.clone();
    finalize_or_abort(
        res,
        file,
        journal,
        source,
        &vault_path,
        resume_path,
        None,
        progress,
    )
}

pub fn rollback_resumed_lock(
    source: &Path,
    resume_path: &Path,
    secret: UnlockSecret<'_>,
) -> VaultResult<()> {
    let (mut state, _) = read_resume_state(resume_path)?;
    let dek = unlock_dek(&state.header, secret)?;
    let mut file = fs::OpenOptions::new().read(true).write(true).open(source)?;
    let mut journal = ResumeJournal::open_existing(resume_path, &state)?;
    recover_shadow_if_needed(&mut file, &mut journal, &mut state, &dek)?;

    let tags = journal.read_tags(state.completed_chunks)?;
    rollback_encrypted(
        &mut file,
        &dek,
        &state.header.stream_nonce_prefix,
        state.chunk_size as usize,
        state.payload_size,
        &tags,
    );
    file.sync_all()?;
    drop(file);
    drop(journal);
    let _ = fs::remove_file(resume_path);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encrypt_chunk_range(
    file: &mut File,
    journal: &mut ResumeJournal,
    resume_path: &Path,
    header: &PublicHeader,
    dek: &[u8; KEY_LEN],
    start_chunk: u32,
    num_chunks: u32,
    chunk_size: usize,
    payload_size: u64,
    recovery_key: Option<&RedactedSecret>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<()> {
    let mut buf = vec![0u8; chunk_size];
    for idx in start_chunk..num_chunks {
        if progress.is_some_and(ProgressTracker::is_save_requested) {
            journal.file.sync_all()?;
            return Err(VaultError::Paused {
                resume_path: resume_path.to_path_buf(),
                completed_chunks: idx,
                total_chunks: num_chunks,
                recovery_key: recovery_key.cloned(),
            });
        }
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            let tags = journal.read_tags(idx)?;
            rollback_encrypted(
                file,
                dek,
                &header.stream_nonce_prefix,
                chunk_size,
                payload_size,
                &tags,
            );
            return Err(VaultError::Cancelled);
        }
        if progress.is_some_and(ProgressTracker::is_save_requested) {
            journal.file.sync_all()?;
            return Err(VaultError::Paused {
                resume_path: resume_path.to_path_buf(),
                completed_chunks: idx,
                total_chunks: num_chunks,
                recovery_key: recovery_key.cloned(),
            });
        }

        let offset = (idx as u64) * (chunk_size as u64);
        let len = (payload_size - offset).min(chunk_size as u64) as usize;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut buf[..len])?;

        let nonce = derive_chunk_nonce(&header.stream_nonce_prefix, idx);
        let sealed = encrypt_bytes(dek, &nonce, &buf[..len], &chunk_aad(idx, payload_size))?;
        if sealed.len() != len + TAG_LEN {
            let tags = journal.read_tags(idx)?;
            rollback_encrypted(
                file,
                dek,
                &header.stream_nonce_prefix,
                chunk_size,
                payload_size,
                &tags,
            );
            return Err(VaultError::InvalidFormat);
        }

        // Write shadow + tag first so a power loss mid-overwrite is always recoverable.
        journal.record_shadow(idx, &sealed[..len], &sealed[len..])?;

        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&sealed[..len])?;
        file.sync_data()?;

        journal.commit_chunk(idx)?;

        if let Some(p) = progress {
            p.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_or_abort(
    res: VaultResult<()>,
    mut file: File,
    mut journal: ResumeJournal,
    source: &Path,
    vault_path: &Path,
    resume_path: &Path,
    recovery_key: Option<Zeroizing<String>>,
    progress: Option<&ProgressTracker>,
) -> VaultResult<LockResult> {
    match res {
        Ok(()) => {
            let tags = journal.read_tags(journal.num_chunks)?;
            let mut footer = Vec::with_capacity(512 + tags.len());
            write_header(&mut footer, &journal.header)?;
            footer.extend_from_slice(&tags);
            let footer_len = u32::try_from(footer.len()).map_err(|_| VaultError::InvalidFormat)?;
            footer.extend_from_slice(&footer_len.to_le_bytes());
            footer.extend_from_slice(&FULL_FOOTER_MAGIC);

            file.seek(SeekFrom::End(0))?;
            file.write_all(&footer)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            drop(journal);
            let _ = fs::remove_file(resume_path);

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
        Err(err @ VaultError::Paused { .. }) => Err(err),
        Err(err @ VaultError::Cancelled) => {
            drop(file);
            drop(journal);
            let _ = fs::remove_file(resume_path);
            Err(err)
        }
        Err(err) => {
            // Keep the journal intact on unexpected I/O errors so partial chunks stay recoverable.
            let _ = journal.file.sync_all();
            let _ = file.sync_all();
            Err(err)
        }
    }
}

fn recover_shadow_if_needed(
    file: &mut File,
    journal: &mut ResumeJournal,
    state: &mut ParsedResumeState,
    dek: &[u8; KEY_LEN],
) -> VaultResult<()> {
    let idx = state.shadow_chunk_idx;
    if idx == NO_SHADOW || idx != state.completed_chunks || idx >= state.num_chunks {
        return Ok(());
    }
    let expected_len = (state.payload_size - (idx as u64) * (state.chunk_size as u64))
        .min(state.chunk_size as u64) as usize;
    if state.shadow_len as usize != expected_len {
        journal.clear_shadow()?;
        state.shadow_chunk_idx = NO_SHADOW;
        return Ok(());
    }

    let mut sealed = vec![0u8; expected_len + TAG_LEN];
    journal.file.seek(SeekFrom::Start(state.shadow_offset))?;
    journal.file.read_exact(&mut sealed[..expected_len])?;
    let tag_offset = state.tags_offset + (idx as u64) * (TAG_LEN as u64);
    journal.file.seek(SeekFrom::Start(tag_offset))?;
    journal.file.read_exact(&mut sealed[expected_len..])?;

    let nonce = derive_chunk_nonce(&state.header.stream_nonce_prefix, idx);
    if decrypt_bytes(dek, &nonce, &sealed, &chunk_aad(idx, state.payload_size)).is_ok() {
        // Shadow holds verified ciphertext; flush it safely to main file and commit chunk.
        let offset = (idx as u64) * (state.chunk_size as u64);
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&sealed[..expected_len])?;
        file.sync_data()?;
        journal.commit_chunk(idx)?;
        state.completed_chunks = idx + 1;
    } else {
        // Power died while writing the shadow slot before touching the main file chunk.
        journal.clear_shadow()?;
    }
    state.shadow_chunk_idx = NO_SHADOW;
    Ok(())
}

struct ParsedResumeState {
    vault_path: PathBuf,
    header: PublicHeader,
    payload_size: u64,
    chunk_size: u32,
    num_chunks: u32,
    completed_chunks: u32,
    shadow_chunk_idx: u32,
    shadow_len: u32,
    shadow_offset: u64,
    tags_offset: u64,
}

struct ResumeJournal {
    file: File,
    header: PublicHeader,
    num_chunks: u32,
    shadow_offset: u64,
    tags_offset: u64,
}

impl ResumeJournal {
    fn create(
        resume_path: &Path,
        vault_path: &Path,
        header: &PublicHeader,
        payload_size: u64,
        chunk_size: u32,
        num_chunks: u32,
    ) -> VaultResult<Self> {
        let vp_str = vault_path
            .to_str()
            .ok_or_else(|| VaultError::InvalidPath(vault_path.display().to_string()))?;
        let vp_bytes = vp_str.as_bytes();
        let vp_len = u32::try_from(vp_bytes.len()).map_err(|_| VaultError::InvalidFormat)?;

        let mut header_bytes = Vec::with_capacity(512);
        write_header(&mut header_bytes, header)?;
        let hdr_len = u32::try_from(header_bytes.len()).map_err(|_| VaultError::InvalidFormat)?;

        let mut preamble = Vec::with_capacity(48 + vp_bytes.len() + header_bytes.len());
        preamble.extend_from_slice(&RESUME_MAGIC);
        preamble.extend_from_slice(&payload_size.to_le_bytes());
        preamble.extend_from_slice(&chunk_size.to_le_bytes());
        preamble.extend_from_slice(&num_chunks.to_le_bytes());
        preamble.extend_from_slice(&0u32.to_le_bytes()); // completed_chunks
        preamble.extend_from_slice(&NO_SHADOW.to_le_bytes());
        preamble.extend_from_slice(&0u32.to_le_bytes()); // shadow_len
        preamble.extend_from_slice(&vp_len.to_le_bytes());
        preamble.extend_from_slice(vp_bytes);
        preamble.extend_from_slice(&hdr_len.to_le_bytes());
        preamble.extend_from_slice(&header_bytes);

        let shadow_offset = preamble.len() as u64;
        let tags_offset = shadow_offset + chunk_size as u64;
        let total_len = tags_offset + (num_chunks as u64) * (TAG_LEN as u64);

        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(resume_path)?;
        file.set_len(total_len)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&preamble)?;
        file.sync_all()?;

        Ok(Self {
            file,
            header: header.clone(),
            num_chunks,
            shadow_offset,
            tags_offset,
        })
    }

    fn open_existing(resume_path: &Path, state: &ParsedResumeState) -> VaultResult<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(resume_path)?;
        Ok(Self {
            file,
            header: state.header.clone(),
            num_chunks: state.num_chunks,
            shadow_offset: state.shadow_offset,
            tags_offset: state.tags_offset,
        })
    }

    fn record_shadow(&mut self, idx: u32, ct_chunk: &[u8], tag: &[u8]) -> VaultResult<()> {
        self.file.seek(SeekFrom::Start(self.shadow_offset))?;
        self.file.write_all(ct_chunk)?;
        self.file.seek(SeekFrom::Start(
            self.tags_offset + (idx as u64) * (TAG_LEN as u64),
        ))?;
        self.file.write_all(tag)?;
        self.file.seek(SeekFrom::Start(OFFSET_SHADOW_IDX))?;
        self.file.write_all(&idx.to_le_bytes())?;
        self.file
            .write_all(&(ct_chunk.len() as u32).to_le_bytes())?;
        self.file.sync_data()?;
        Ok(())
    }

    fn commit_chunk(&mut self, idx: u32) -> VaultResult<()> {
        self.file.seek(SeekFrom::Start(OFFSET_COMPLETED))?;
        self.file.write_all(&(idx + 1).to_le_bytes())?;
        self.file.write_all(&NO_SHADOW.to_le_bytes())?;
        self.file.write_all(&0u32.to_le_bytes())?;
        self.file.sync_data()?;
        Ok(())
    }

    fn clear_shadow(&mut self) -> VaultResult<()> {
        self.file.seek(SeekFrom::Start(OFFSET_SHADOW_IDX))?;
        self.file.write_all(&NO_SHADOW.to_le_bytes())?;
        self.file.write_all(&0u32.to_le_bytes())?;
        self.file.sync_data()?;
        Ok(())
    }

    fn read_tags(&mut self, count: u32) -> VaultResult<Vec<u8>> {
        let mut tags = vec![0u8; (count as usize) * TAG_LEN];
        self.file.seek(SeekFrom::Start(self.tags_offset))?;
        self.file.read_exact(&mut tags)?;
        Ok(tags)
    }
}

fn read_resume_state(resume_path: &Path) -> VaultResult<(ParsedResumeState, Vec<u8>)> {
    let mut file = File::open(resume_path)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| VaultError::InvalidFormat)?;
    if magic != RESUME_MAGIC {
        return Err(VaultError::InvalidFormat);
    }

    let payload_size = read_u64(&mut file)?;
    let chunk_size = read_u32(&mut file)?;
    let num_chunks = read_u32(&mut file)?;
    let completed_chunks = read_u32(&mut file)?;
    let shadow_chunk_idx = read_u32(&mut file)?;
    let shadow_len = read_u32(&mut file)?;

    if chunk_size == 0 || completed_chunks > num_chunks {
        return Err(VaultError::InvalidFormat);
    }

    let vp_len = read_u32(&mut file)? as usize;
    if vp_len == 0 || vp_len > MAX_VAULT_PATH_LEN {
        return Err(VaultError::InvalidFormat);
    }
    let mut vp_bytes = vec![0u8; vp_len];
    file.read_exact(&mut vp_bytes)?;
    let vp_str = std::str::from_utf8(&vp_bytes).map_err(|_| VaultError::InvalidFormat)?;
    let vault_path = PathBuf::from(vp_str);

    let hdr_len = read_u32(&mut file)? as usize;
    if hdr_len == 0 || hdr_len > 1024 * 1024 {
        return Err(VaultError::InvalidFormat);
    }
    let mut hdr_bytes = vec![0u8; hdr_len];
    file.read_exact(&mut hdr_bytes)?;
    let mut cursor = io::Cursor::new(hdr_bytes.as_slice());
    let (header, _) = read_header(&mut cursor)?;

    let shadow_offset = file.stream_position()?;
    let tags_offset = shadow_offset + chunk_size as u64;
    let expected_len = (num_chunks as u64)
        .checked_mul(TAG_LEN as u64)
        .and_then(|t| tags_offset.checked_add(t))
        .ok_or(VaultError::InvalidFormat)?;
    if file.metadata()?.len() < expected_len {
        return Err(VaultError::InvalidFormat);
    }

    Ok((
        ParsedResumeState {
            vault_path,
            header,
            payload_size,
            chunk_size,
            num_chunks,
            completed_chunks,
            shadow_chunk_idx,
            shadow_len,
            shadow_offset,
            tags_offset,
        },
        hdr_bytes,
    ))
}

fn read_u32<R: Read>(r: &mut R) -> VaultResult<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)
        .map_err(|_| VaultError::InvalidFormat)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> VaultResult<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)
        .map_err(|_| VaultError::InvalidFormat)?;
    Ok(u64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_bytes;
    use crate::engine::LockOptions;
    use crate::format::{KdfParams, LockMode};
    use crate::inplace_full::{lock_file_in_place, unlock_file_in_place};

    fn test_opts() -> LockOptions<'static> {
        LockOptions {
            password: "pw-resume",
            mode: LockMode::FullStream,
            create_recovery_key: true,
            kdf: KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            remove_source: true,
            chunk_size: 16,
            quick_header_bytes: 0,
            fixed_recovery_key: None,
        }
    }

    fn temp_dir(tag: &str) -> VaultResult<PathBuf> {
        let id = random_bytes::<4>()?;
        let dir = std::env::temp_dir().join(format!(
            "vf-resume-{tag}-{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3]
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn pause_save_then_resume_or_rollback() -> VaultResult<()> {
        let dir = temp_dir("pause")?;
        let src = dir.join("movie.dat");
        let original: Vec<u8> = (0..75).map(|i| (i * 7) as u8).collect();
        fs::write(&src, &original)?;
        let vault = dir.join("movie.dat.vfg");

        let prog = ProgressTracker::new();
        prog.request_save_pause();
        let res = lock_file_in_place(&src, &vault, &test_opts(), Some(&prog));
        let Err(VaultError::Paused { resume_path, .. }) = res else {
            return Err(VaultError::InvalidFormat);
        };
        assert!(resume_path.exists());

        assert!(
            resume_lock_file(&src, &resume_path, UnlockSecret::Password("wrong"), None).is_err()
        );
        let done = resume_lock_file(
            &src,
            &resume_path,
            UnlockSecret::Password("pw-resume"),
            None,
        )?;
        assert!(!resume_path.exists());
        assert_eq!(done.vault_path, vault);

        let unlocked = unlock_file_in_place(
            &vault,
            &dir,
            UnlockSecret::Password("pw-resume"),
            true,
            None,
        )?;
        assert_eq!(fs::read(&unlocked.restored_path)?, original);

        // Also verify rollback from a mid-progress paused state.
        fs::write(&src, &original)?;
        let prog2 = ProgressTracker::new();
        prog2.request_save_pause();
        let Err(VaultError::Paused {
            resume_path: rp2, ..
        }) = lock_file_in_place(&src, &vault, &test_opts(), Some(&prog2))
        else {
            return Err(VaultError::InvalidFormat);
        };
        rollback_resumed_lock(&src, &rp2, UnlockSecret::Password("pw-resume"))?;
        assert!(!rp2.exists());
        assert_eq!(fs::read(&src)?, original);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn recovers_from_simulated_power_loss_in_shadow_slot() -> VaultResult<()> {
        let dir = temp_dir("crash")?;
        let src = dir.join("crash.bin");
        let original: Vec<u8> = (0..64).map(|i| (i * 11) as u8).collect();
        fs::write(&src, &original)?;
        let vault = dir.join("crash.bin.vfg");

        let prog = ProgressTracker::new();
        prog.request_save_pause();
        let Err(VaultError::Paused { resume_path, .. }) =
            lock_file_in_place(&src, &vault, &test_opts(), Some(&prog))
        else {
            return Err(VaultError::InvalidFormat);
        };

        // Simulate power dying mid-overwrite on chunk 0: encrypt chunk 0 into shadow, corrupt chunk 0 in main file.
        let (state, _) = read_resume_state(&resume_path)?;
        let dek = unlock_dek(&state.header, UnlockSecret::Password("pw-resume"))?;
        let mut j = ResumeJournal::open_existing(&resume_path, &state)?;
        let nonce = derive_chunk_nonce(&state.header.stream_nonce_prefix, 0);
        let sealed = encrypt_bytes(&dek, &nonce, &original[0..16], &chunk_aad(0, 64))?;
        j.record_shadow(0, &sealed[..16], &sealed[16..])?;
        drop(j);

        let mut raw = fs::read(&src)?;
        raw[0..16].fill(0xAA);
        fs::write(&src, raw)?;

        resume_lock_file(
            &src,
            &resume_path,
            UnlockSecret::Password("pw-resume"),
            None,
        )?;
        let unlocked = unlock_file_in_place(
            &vault,
            &dir,
            UnlockSecret::Password("pw-resume"),
            true,
            None,
        )?;
        assert_eq!(fs::read(&unlocked.restored_path)?, original);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
