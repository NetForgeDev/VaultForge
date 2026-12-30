use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes};
use crate::engine::{UnlockResult, UnlockSecret, decrypt_metadata, unlock_dek};
use crate::error::{VaultError, VaultResult};
use crate::format::{PublicHeader, QUICK_FOOTER_MAGIC, QUICK_FOOTER_TRAILER_LEN, write_header};
use crate::header_ops::{
    has_footer_magic, read_footer_parts, sanitize_file_name, unique_restored_path,
};
use crate::stream::{TAG_LEN, chunk_aad};

pub(crate) fn lock_quick_in_place(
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

pub(crate) fn unlock_quick_in_place(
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

pub(crate) fn is_quick_v2_footer(path: &Path) -> bool {
    has_footer_magic(path, &QUICK_FOOTER_MAGIC, QUICK_FOOTER_TRAILER_LEN)
}

pub(crate) fn read_quick_footer(path: &Path) -> VaultResult<(PublicHeader, [u8; TAG_LEN], u64)> {
    let (header, rest, payload_len) =
        read_footer_parts(path, &QUICK_FOOTER_MAGIC, QUICK_FOOTER_TRAILER_LEN)?;
    let tag: [u8; TAG_LEN] = rest.try_into().map_err(|_| VaultError::InvalidFormat)?;
    Ok((header, tag, payload_len))
}
