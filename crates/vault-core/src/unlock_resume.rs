use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce};
use crate::error::{VaultError, VaultResult};
use crate::header_ops::{read_u32_le, read_u64_le};
use crate::inplace_full::{TAG_LEN, chunk_aad};

pub const UNLOCK_RESUME_MAGIC: [u8; 8] = *b"VFGUNL1\0";
pub const UNLOCK_RESUME_EXTENSION: &str = "vfg-unlock";
const OFFSET_COMPLETED: u64 = 24;
const OFFSET_SHADOW_IDX: u64 = 28;
const SHADOW_OFFSET: u64 = 36;
const NO_SHADOW: u32 = u32::MAX;

pub fn unlock_resume_sibling_path(vault_path: &Path) -> PathBuf {
    let mut name = vault_path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(UNLOCK_RESUME_EXTENSION);
    vault_path.with_file_name(name)
}

/// Power-loss-safe sidecar journal storing ONLY the active chunk's original ciphertext
/// (never plaintext or keys) so interrupted in-place unlocks recover transparently.
pub(crate) struct UnlockJournal {
    file: File,
}

impl UnlockJournal {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_or_create(
        journal_path: &Path,
        data_file: &mut File,
        dek: &[u8; KEY_LEN],
        prefix: &[u8; 8],
        payload_size: u64,
        chunk_size: usize,
        num_chunks: u32,
        tags: &[u8],
    ) -> VaultResult<(Self, u32)> {
        if journal_path.exists() {
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(journal_path)?;
            let mut state = read_state(&mut file, payload_size, chunk_size as u32, num_chunks)?;
            let mut journal = Self { file };
            recover_shadow_if_needed(
                data_file,
                &mut journal,
                &mut state,
                dek,
                prefix,
                payload_size,
                chunk_size,
                tags,
            )?;
            return Ok((journal, state.completed_chunks));
        }

        let total_len = SHADOW_OFFSET
            .checked_add(chunk_size as u64)
            .ok_or(VaultError::InvalidFormat)?;
        let mut preamble = [0u8; SHADOW_OFFSET as usize];
        preamble[0..8].copy_from_slice(&UNLOCK_RESUME_MAGIC);
        preamble[8..16].copy_from_slice(&payload_size.to_le_bytes());
        preamble[16..20].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        preamble[20..24].copy_from_slice(&num_chunks.to_le_bytes());
        preamble[24..28].copy_from_slice(&0u32.to_le_bytes());
        preamble[28..32].copy_from_slice(&NO_SHADOW.to_le_bytes());
        preamble[32..36].copy_from_slice(&0u32.to_le_bytes());

        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(journal_path)?;
        file.set_len(total_len)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&preamble)?;
        file.sync_all()?;
        Ok((Self { file }, 0))
    }

    pub(crate) fn record_shadow(&mut self, idx: u32, ct_chunk: &[u8]) -> VaultResult<()> {
        self.file.seek(SeekFrom::Start(SHADOW_OFFSET))?;
        self.file.write_all(ct_chunk)?;
        self.file.seek(SeekFrom::Start(OFFSET_SHADOW_IDX))?;
        self.file.write_all(&idx.to_le_bytes())?;
        self.file
            .write_all(&(ct_chunk.len() as u32).to_le_bytes())?;
        self.file.sync_data()?;
        Ok(())
    }

    pub(crate) fn commit_chunk(&mut self, idx: u32) -> VaultResult<()> {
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
}

struct UnlockResumeState {
    completed_chunks: u32,
    shadow_chunk_idx: u32,
    shadow_len: u32,
}

fn read_state(
    file: &mut File,
    expected_payload: u64,
    expected_chunk_size: u32,
    expected_num_chunks: u32,
) -> VaultResult<UnlockResumeState> {
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| VaultError::InvalidFormat)?;
    if magic != UNLOCK_RESUME_MAGIC {
        return Err(VaultError::InvalidFormat);
    }
    let payload_size = read_u64_le(file).map_err(|_| VaultError::InvalidFormat)?;
    let chunk_size = read_u32_le(file).map_err(|_| VaultError::InvalidFormat)?;
    let num_chunks = read_u32_le(file).map_err(|_| VaultError::InvalidFormat)?;
    let completed_chunks = read_u32_le(file).map_err(|_| VaultError::InvalidFormat)?;
    let shadow_chunk_idx = read_u32_le(file).map_err(|_| VaultError::InvalidFormat)?;
    let shadow_len = read_u32_le(file).map_err(|_| VaultError::InvalidFormat)?;

    if chunk_size == 0
        || payload_size != expected_payload
        || chunk_size != expected_chunk_size
        || num_chunks != expected_num_chunks
        || completed_chunks > num_chunks
    {
        return Err(VaultError::InvalidFormat);
    }
    let expected_len = SHADOW_OFFSET
        .checked_add(chunk_size as u64)
        .ok_or(VaultError::InvalidFormat)?;
    if file.metadata()?.len() < expected_len {
        return Err(VaultError::InvalidFormat);
    }
    Ok(UnlockResumeState {
        completed_chunks,
        shadow_chunk_idx,
        shadow_len,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_shadow_if_needed(
    data_file: &mut File,
    journal: &mut UnlockJournal,
    state: &mut UnlockResumeState,
    dek: &[u8; KEY_LEN],
    prefix: &[u8; 8],
    payload_size: u64,
    chunk_size: usize,
    tags: &[u8],
) -> VaultResult<()> {
    let idx = state.shadow_chunk_idx;
    if idx == NO_SHADOW || idx != state.completed_chunks || idx >= (tags.len() / TAG_LEN) as u32 {
        return Ok(());
    }
    let offset = (idx as u64) * (chunk_size as u64);
    let expected_len = (payload_size - offset).min(chunk_size as u64) as usize;
    if state.shadow_len as usize != expected_len {
        journal.clear_shadow()?;
        state.shadow_chunk_idx = NO_SHADOW;
        return Ok(());
    }

    let mut sealed = vec![0u8; expected_len + TAG_LEN];
    journal.file.seek(SeekFrom::Start(SHADOW_OFFSET))?;
    journal.file.read_exact(&mut sealed[..expected_len])?;
    let tag_start = (idx as usize) * TAG_LEN;
    sealed[expected_len..].copy_from_slice(&tags[tag_start..tag_start + TAG_LEN]);

    let nonce = derive_chunk_nonce(prefix, idx);
    if let Ok(plain) = decrypt_bytes(dek, &nonce, &sealed, &chunk_aad(idx, payload_size)) {
        // Shadow holds verified original ciphertext; write decrypted bytes cleanly to main file.
        data_file.seek(SeekFrom::Start(offset))?;
        data_file.write_all(&plain)?;
        data_file.sync_data()?;
        journal.commit_chunk(idx)?;
        state.completed_chunks = idx + 1;
    } else {
        // Power died while writing the shadow slot before touching the main file chunk.
        journal.clear_shadow()?;
    }
    state.shadow_chunk_idx = NO_SHADOW;
    Ok(())
}
