use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{VaultError, VaultResult};

const ENTRY_END: u8 = 0;
const ENTRY_DIR: u8 = 1;
const ENTRY_FILE: u8 = 2;
const COPY_BUF_SIZE: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;

pub fn pack_paths<W: Write>(roots: &[&Path], writer: &mut W) -> VaultResult<u64> {
    if roots.is_empty() {
        return Err(VaultError::InvalidPath(
            "no input paths provided".to_owned(),
        ));
    }

    let mut total_bytes = 0u64;
    for root in roots {
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| VaultError::InvalidPath(root.display().to_string()))?;
        let meta = fs::symlink_metadata(root)?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::InvalidPath(format!(
                "symlinks are not supported: {}",
                root.display()
            )));
        }

        if meta.is_dir() {
            total_bytes = total_bytes.saturating_add(write_dir_recursive(root, name, writer)?);
        } else if meta.is_file() {
            total_bytes = total_bytes.saturating_add(write_file_entry(root, name, writer)?);
        }
    }

    writer.write_all(&[ENTRY_END])?;
    Ok(total_bytes)
}

pub fn unpack_archive<R: Read>(reader: &mut R, dest_dir: &Path) -> VaultResult<()> {
    fs::create_dir_all(dest_dir)?;
    let mut buf = vec![0u8; COPY_BUF_SIZE];

    loop {
        let mut kind = [0u8; 1];
        reader.read_exact(&mut kind)?;
        match kind[0] {
            ENTRY_END => return Ok(()),
            ENTRY_DIR => {
                let rel = read_safe_rel_path(reader)?;
                fs::create_dir_all(dest_dir.join(rel))?;
            }
            ENTRY_FILE => {
                let rel = read_safe_rel_path(reader)?;
                let target = dest_dir.join(rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let len = read_u64(reader)?;
                let mut file = File::create(target)?;
                copy_exact(reader, &mut file, len, &mut buf)?;
                file.sync_all()?;
            }
            _ => return Err(VaultError::InvalidFormat),
        }
    }
}

fn write_dir_recursive<W: Write>(dir: &Path, rel: &str, writer: &mut W) -> VaultResult<u64> {
    write_entry_header(writer, ENTRY_DIR, rel)?;
    let mut total = 0u64;

    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| VaultError::InvalidPath(path.display().to_string()))?;
        let child_rel = format!("{rel}/{name}");

        if meta.is_dir() {
            total = total.saturating_add(write_dir_recursive(&path, &child_rel, writer)?);
        } else if meta.is_file() {
            total = total.saturating_add(write_file_entry(&path, &child_rel, writer)?);
        }
    }

    Ok(total)
}

fn write_file_entry<W: Write>(path: &Path, rel: &str, writer: &mut W) -> VaultResult<u64> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    write_entry_header(writer, ENTRY_FILE, rel)?;
    writer.write_all(&len.to_le_bytes())?;

    let mut reader = BufReader::new(file);
    let copied = io::copy(&mut reader, writer)?;
    if copied != len {
        return Err(VaultError::InvalidFormat);
    }
    Ok(len)
}

fn write_entry_header<W: Write>(writer: &mut W, kind: u8, rel: &str) -> VaultResult<()> {
    let bytes = rel.as_bytes();
    let len = u32::try_from(bytes.len()).map_err(|_| VaultError::InvalidPath(rel.to_owned()))?;
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES {
        return Err(VaultError::InvalidPath(rel.to_owned()));
    }
    writer.write_all(&[kind])?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

fn read_safe_rel_path<R: Read>(reader: &mut R) -> VaultResult<PathBuf> {
    let len = read_u32(reader)? as usize;
    if len == 0 || len > MAX_PATH_BYTES {
        return Err(VaultError::InvalidFormat);
    }
    let mut raw = vec![0u8; len];
    reader.read_exact(&mut raw)?;
    let rel_str = std::str::from_utf8(&raw).map_err(|_| VaultError::InvalidFormat)?;
    if rel_str.contains('\0') {
        return Err(VaultError::InvalidFormat);
    }

    // Reject absolute paths, drive prefixes, and parent traversals (Zip-Slip guard).
    let mut safe = PathBuf::new();
    for segment in rel_str.split('/') {
        let p = Path::new(segment);
        match p.components().next() {
            Some(Component::Normal(name)) if p.components().count() == 1 => safe.push(name),
            _ => return Err(VaultError::InvalidFormat),
        }
    }
    if safe.as_os_str().is_empty() {
        return Err(VaultError::InvalidFormat);
    }
    Ok(safe)
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    buf: &mut [u8],
) -> VaultResult<()> {
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = reader.read(&mut buf[..want])?;
        if read == 0 {
            return Err(VaultError::InvalidFormat);
        }
        writer.write_all(&buf[..read])?;
        remaining -= read as u64;
    }
    Ok(())
}

fn read_u32<R: Read>(reader: &mut R) -> VaultResult<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(reader: &mut R) -> VaultResult<u64> {
    let mut b = [0u8; 8];
    reader.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
