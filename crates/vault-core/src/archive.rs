use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{VaultError, VaultResult};
use std::sync::atomic::Ordering;

use crate::sealed::ProgressTracker;

const ENTRY_END: u8 = 0;
const ENTRY_DIR: u8 = 1;
const ENTRY_FILE: u8 = 2;
const COPY_BUF_SIZE: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;

pub fn pack_paths<W: Write>(roots: &[&Path], writer: &mut W) -> VaultResult<u64> {
    pack_paths_with_progress(roots, writer, None)
}

pub fn pack_paths_with_progress<W: Write>(
    roots: &[&Path],
    writer: &mut W,
    progress: Option<&ProgressTracker>,
) -> VaultResult<u64> {
    pack_paths_with_root_name(roots, None, writer, progress)
}

pub fn pack_paths_with_root_name<W: Write>(
    roots: &[&Path],
    single_root_name: Option<&str>,
    writer: &mut W,
    progress: Option<&ProgressTracker>,
) -> VaultResult<u64> {
    if roots.is_empty() {
        return Err(VaultError::InvalidPath(
            "no input paths provided".to_owned(),
        ));
    }

    if let Some(p) = progress {
        let estimated = roots
            .iter()
            .map(|r| measure_bytes(r))
            .fold(0u64, u64::saturating_add);
        p.files_total.store(1, Ordering::Relaxed);
        p.bytes_total.store(estimated, Ordering::Relaxed);
    }

    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut total_bytes = 0u64;
    for root in roots {
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            return Err(VaultError::Cancelled);
        }
        let name = match (roots.len(), single_root_name) {
            (1, Some(override_name)) if !override_name.is_empty() => override_name,
            _ => root
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| VaultError::InvalidPath(root.display().to_string()))?,
        };
        let meta = fs::symlink_metadata(root)?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::InvalidPath(format!(
                "symlinks are not supported: {}",
                root.display()
            )));
        }

        if meta.is_dir() {
            total_bytes = total_bytes
                .saturating_add(write_dir_recursive(root, name, writer, &mut buf, progress)?);
        } else if meta.is_file() {
            total_bytes = total_bytes
                .saturating_add(write_file_entry(root, name, writer, &mut buf, progress)?);
        }
    }

    writer.write_all(&[ENTRY_END])?;
    Ok(total_bytes)
}

pub fn unpack_archive<R: Read>(reader: &mut R, dest_dir: &Path) -> VaultResult<()> {
    unpack_archive_with_progress(reader, dest_dir, None)
}

pub fn unpack_archive_with_progress<R: Read>(
    reader: &mut R,
    dest_dir: &Path,
    progress: Option<&ProgressTracker>,
) -> VaultResult<()> {
    unpack_archive_unique_with_progress(reader, dest_dir, progress).map(|_| ())
}

pub(crate) fn unpack_archive_unique_with_progress<R: Read>(
    reader: &mut R,
    dest_dir: &Path,
    progress: Option<&ProgressTracker>,
) -> VaultResult<Vec<PathBuf>> {
    fs::create_dir_all(dest_dir)?;
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut root_map: HashMap<String, String> = HashMap::new();
    let mut created_roots: Vec<PathBuf> = Vec::new();

    let res = (|| -> VaultResult<()> {
        loop {
            if progress.is_some_and(ProgressTracker::wait_while_paused) {
                return Err(VaultError::Cancelled);
            }
            let mut kind = [0u8; 1];
            reader.read_exact(&mut kind)?;
            match kind[0] {
                ENTRY_END => return Ok(()),
                ENTRY_DIR => {
                    let rel = read_safe_rel_path(reader)?;
                    let mapped =
                        map_safe_rel_path(&rel, dest_dir, &mut root_map, &mut created_roots)?;
                    fs::create_dir_all(dest_dir.join(mapped))?;
                }
                ENTRY_FILE => {
                    let rel = read_safe_rel_path(reader)?;
                    let mapped =
                        map_safe_rel_path(&rel, dest_dir, &mut root_map, &mut created_roots)?;
                    let target = dest_dir.join(mapped);
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let len = read_u64(reader)?;
                    let mut file = File::create(&target)?;
                    copy_exact_with_progress(reader, &mut file, len, &mut buf, progress)?;
                    file.sync_all()?;
                }
                _ => return Err(VaultError::InvalidFormat),
            }
        }
    })();

    // Clean up partially extracted roots on any error so tampered streams leave nothing on disk.
    if let Err(err) = res {
        for p in created_roots {
            if p.is_dir() {
                let _ = fs::remove_dir_all(p);
            } else {
                let _ = fs::remove_file(p);
            }
        }
        return Err(err);
    }
    Ok(created_roots)
}

fn map_safe_rel_path(
    rel: &Path,
    dest_dir: &Path,
    root_map: &mut HashMap<String, String>,
    created_roots: &mut Vec<PathBuf>,
) -> VaultResult<PathBuf> {
    let mut comps = rel.components();
    let Some(Component::Normal(first)) = comps.next() else {
        return Err(VaultError::InvalidFormat);
    };
    let first_str = first.to_str().ok_or(VaultError::InvalidFormat)?.to_owned();
    let mapped = if let Some(existing) = root_map.get(&first_str) {
        existing.clone()
    } else {
        let candidate = crate::engine::unique_restored_path(dest_dir, &first_str);
        let mapped_name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(VaultError::InvalidFormat)?
            .to_owned();
        created_roots.push(candidate);
        root_map.insert(first_str, mapped_name.clone());
        mapped_name
    };
    let mut out = PathBuf::from(mapped);
    for rest in comps {
        out.push(rest);
    }
    Ok(out)
}

fn write_dir_recursive<W: Write>(
    dir: &Path,
    rel: &str,
    writer: &mut W,
    buf: &mut [u8],
    progress: Option<&ProgressTracker>,
) -> VaultResult<u64> {
    write_entry_header(writer, ENTRY_DIR, rel)?;
    let mut total = 0u64;

    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            return Err(VaultError::Cancelled);
        }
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
            total = total.saturating_add(write_dir_recursive(
                &path, &child_rel, writer, buf, progress,
            )?);
        } else if meta.is_file() {
            total =
                total.saturating_add(write_file_entry(&path, &child_rel, writer, buf, progress)?);
        }
    }

    Ok(total)
}

fn write_file_entry<W: Write>(
    path: &Path,
    rel: &str,
    writer: &mut W,
    buf: &mut [u8],
    progress: Option<&ProgressTracker>,
) -> VaultResult<u64> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    write_entry_header(writer, ENTRY_FILE, rel)?;
    writer.write_all(&len.to_le_bytes())?;

    let mut reader = BufReader::new(file);
    let mut copied = 0u64;
    loop {
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            return Err(VaultError::Cancelled);
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        copied += n as u64;
        if let Some(p) = progress {
            p.bytes_done.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    if copied != len {
        return Err(VaultError::InvalidFormat);
    }
    Ok(len)
}

fn measure_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| measure_bytes(&e.path()))
        .fold(0u64, u64::saturating_add)
}

fn copy_exact_with_progress<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    buf: &mut [u8],
    progress: Option<&ProgressTracker>,
) -> VaultResult<()> {
    while remaining > 0 {
        if progress.is_some_and(ProgressTracker::wait_while_paused) {
            return Err(VaultError::Cancelled);
        }
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = reader.read(&mut buf[..want])?;
        if read == 0 {
            return Err(VaultError::InvalidFormat);
        }
        writer.write_all(&buf[..read])?;
        remaining -= read as u64;
        if let Some(p) = progress {
            p.bytes_done.fetch_add(read as u64, Ordering::Relaxed);
        }
    }
    Ok(())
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
