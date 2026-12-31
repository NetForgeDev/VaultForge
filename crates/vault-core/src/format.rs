use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::crypto::{NONCE_LEN, SALT_LEN};
use crate::error::{VaultError, VaultResult};

// Keep magic bytes in one constant so rebranding requires a single-line change.
pub const MAGIC: [u8; 8] = *b"VAULTFG\0";
pub const VAULT_EXTENSION: &str = "vfg";
pub const FORMAT_VERSION: u16 = 1;
pub const QUICK_FOOTER_MAGIC: [u8; 8] = *b"VFGFTR2\0";
pub const QUICK_FOOTER_TRAILER_LEN: usize = 4 + 8;
pub const FULL_FOOTER_MAGIC: [u8; 8] = *b"VFGFUL2\0";
pub const FULL_FOOTER_TRAILER_LEN: usize = 4 + 8;
pub const SHIELD_FOOTER_MAGIC: [u8; 8] = *b"VFGSHD1\0";
pub const SHIELD_FOOTER_TRAILER_LEN: usize = 4 + 8;
pub const FOLDER_META_FILE: &str = ".vaultforge-meta.vfg";
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_HINT_BYTES: usize = 256;
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
pub const DEFAULT_QUICK_HEADER_BYTES: u64 = 4 * 1024 * 1024;
pub const WRAPPED_DEK_LEN: usize = 32 + 16;
pub const MIN_KDF_M_COST_KIB: u32 = 1024;
pub const MAX_KDF_M_COST_KIB: u32 = 1024 * 1024;
pub const MAX_KDF_T_COST: u32 = 32;
pub const MAX_KDF_P_COST: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockMode {
    FullStream,
    QuickHeader,
    ShieldAcl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKind {
    File,
    Directory,
    Bundle,
}

impl LockMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::FullStream => "Full AES",
            Self::QuickHeader => "Quick Vault",
            Self::ShieldAcl => "Shield Lock",
        }
    }
}

impl ItemKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Directory => "Folder",
            Self::Bundle => "Bundle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // RFC 9106 balanced interactive cost: 64 MiB memory, 3 passes, 1 lane.
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Rejects untrusted header/backup KDF costs that could cause OOM or CPU DoS.
    pub fn validate(&self) -> VaultResult<()> {
        if !(MIN_KDF_M_COST_KIB..=MAX_KDF_M_COST_KIB).contains(&self.m_cost_kib)
            || !(1..=MAX_KDF_T_COST).contains(&self.t_cost)
            || !(1..=MAX_KDF_P_COST).contains(&self.p_cost)
        {
            return Err(VaultError::Kdf(format!(
                "out-of-range Argon2id params (m={} KiB, t={}, p={})",
                self.m_cost_kib, self.t_cost, self.p_cost
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped_dek: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicHeader {
    pub mode: LockMode,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub quick_header_bytes: u64,
    pub stream_nonce_prefix: [u8; 8],
    pub password_slot: KeySlot,
    pub recovery_slot: Option<KeySlot>,
    pub meta_nonce: [u8; NONCE_LEN],
    pub encrypted_meta: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub original_name: String,
    pub item_kind: ItemKind,
    pub payload_size: u64,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_store_id: Option<String>,
}

pub fn has_magic(prefix: &[u8]) -> bool {
    prefix.len() >= MAGIC.len() && prefix[..MAGIC.len()] == MAGIC
}

pub fn has_quick_footer_magic(suffix: &[u8]) -> bool {
    suffix.len() >= QUICK_FOOTER_MAGIC.len()
        && suffix[suffix.len() - QUICK_FOOTER_MAGIC.len()..] == QUICK_FOOTER_MAGIC
}

pub fn has_full_footer_magic(suffix: &[u8]) -> bool {
    suffix.len() >= FULL_FOOTER_MAGIC.len()
        && suffix[suffix.len() - FULL_FOOTER_MAGIC.len()..] == FULL_FOOTER_MAGIC
}

pub fn has_shield_footer_magic(suffix: &[u8]) -> bool {
    suffix.len() >= SHIELD_FOOTER_MAGIC.len()
        && suffix[suffix.len() - SHIELD_FOOTER_MAGIC.len()..] == SHIELD_FOOTER_MAGIC
}

pub fn slot_aad(label: &[u8], mode: LockMode, kdf: &KdfParams, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(label.len() + 1 + 12 + SALT_LEN);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(label);
    aad.push(match mode {
        LockMode::FullStream => 1,
        LockMode::QuickHeader => 2,
        LockMode::ShieldAcl => 3,
    });
    aad.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&kdf.t_cost.to_le_bytes());
    aad.extend_from_slice(&kdf.p_cost.to_le_bytes());
    aad.extend_from_slice(salt);
    aad
}

pub(crate) fn append_hint_aad(aad: &mut Vec<u8>, hint: Option<&str>) {
    // Only extend AAD when a hint is present so legacy v1.0-v1.9.3 headers keep identical AAD.
    if let Some(h) = hint {
        aad.push(1);
        aad.extend_from_slice(&(h.len() as u32).to_le_bytes());
        aad.extend_from_slice(h.as_bytes());
    }
}

pub fn write_header<W: Write>(writer: &mut W, header: &PublicHeader) -> VaultResult<Vec<u8>> {
    let json = serde_json::to_vec(header)?;
    if json.len() > MAX_HEADER_BYTES {
        return Err(VaultError::InvalidFormat);
    }

    let len = u32::try_from(json.len()).map_err(|_| VaultError::InvalidFormat)?;
    writer.write_all(&MAGIC)?;
    writer.write_all(&FORMAT_VERSION.to_le_bytes())?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&json)?;
    Ok(json)
}

pub fn read_header<R: Read>(reader: &mut R) -> VaultResult<(PublicHeader, Vec<u8>)> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|_| VaultError::InvalidFormat)?;
    if magic != MAGIC {
        return Err(VaultError::InvalidFormat);
    }

    let mut ver_bytes = [0u8; 2];
    reader
        .read_exact(&mut ver_bytes)
        .map_err(|_| VaultError::InvalidFormat)?;
    let version = u16::from_le_bytes(ver_bytes);
    if version != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }

    let mut len_bytes = [0u8; 4];
    reader
        .read_exact(&mut len_bytes)
        .map_err(|_| VaultError::InvalidFormat)?;
    let header_len = u32::from_le_bytes(len_bytes) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(VaultError::InvalidFormat);
    }

    let mut json = vec![0u8; header_len];
    reader
        .read_exact(&mut json)
        .map_err(|_| VaultError::InvalidFormat)?;
    let header: PublicHeader =
        serde_json::from_slice(&json).map_err(|_| VaultError::InvalidFormat)?;
    header.kdf.validate()?;
    if let Some(hint) = &header.password_hint
        && (hint.is_empty() || hint.len() > MAX_HINT_BYTES)
    {
        return Err(VaultError::InvalidFormat);
    }
    if (header.mode == LockMode::FullStream && header.chunk_size == 0)
        || header.password_slot.wrapped_dek.len() != WRAPPED_DEK_LEN
    {
        return Err(VaultError::InvalidFormat);
    }
    if let Some(slot) = &header.recovery_slot
        && slot.wrapped_dek.len() != WRAPPED_DEK_LEN
    {
        return Err(VaultError::InvalidFormat);
    }

    Ok((header, json))
}
