use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use vault_core::crypto::{hex_encode, random_bytes};

use crate::pending_sync::{queue_dir, with_state_lock};

const OP_LOCK_DIR: &str = "op-locks";

/// Cross-process + in-process RAII lock guarding target paths (including ancestor/descendant overlap)
/// so two popups, Dashboard jobs, or `vault-agent` can never mutate the same file/folder concurrently.
pub(crate) struct OpLockGuard {
    lock_file: PathBuf,
}

impl Drop for OpLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_file);
    }
}

impl OpLockGuard {
    pub(crate) fn acquire(db_path: &Path, paths: &[PathBuf]) -> Result<Self, String> {
        let requested: Vec<String> = paths.iter().map(|p| normalize_path(p)).collect();
        if requested.is_empty() {
            return Err("No target path provided.".to_owned());
        }
        let dir = queue_dir(db_path).join(OP_LOCK_DIR);
        let lock_file = with_state_lock(db_path, || -> Result<PathBuf, String> {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            check_and_reclaim_conflicts(&dir, &requested)?;

            let id = random_bytes::<8>().map_err(|e| e.to_string())?;
            let path = dir.join(format!("{}-{}.lock", std::process::id(), hex_encode(&id)));
            let mut body = format!("{}\n", std::process::id());
            for p in &requested {
                body.push_str(p);
                body.push('\n');
            }
            let mut file = File::create(&path).map_err(|e| e.to_string())?;
            file.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            Ok(path)
        })??;
        Ok(Self { lock_file })
    }
}

fn check_and_reclaim_conflicts(dir: &Path, requested: &[String]) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = content.lines();
        let Some(pid) = lines.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        let held: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
        let overlaps = requested
            .iter()
            .any(|req| held.iter().any(|h| paths_overlap(req, h)));
        if !overlaps {
            continue;
        }
        if is_process_alive(pid) {
            return Err(
                "This item (or a parent/child folder) is currently busy with another VaultForge operation."
                    .to_owned(),
            );
        }
        // Reclaim lock files left behind by a crashed or force-killed process.
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

fn normalize_path(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = abs.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut norm = trimmed.replace('\\', "/");
    if cfg!(target_os = "windows") {
        norm = norm.to_ascii_lowercase();
    }
    while norm.len() > 1 && norm.ends_with('/') {
        norm.pop();
    }
    norm
}

fn paths_overlap(a: &str, b: &str) -> bool {
    if a == b || a == "/" || b == "/" {
        return true;
    }
    let a_prefix = format!("{a}/");
    let b_prefix = format!("{b}/");
    b.starts_with(&a_prefix) || a.starts_with(&b_prefix)
}

pub(crate) fn hash_recovery_key(key: &str) -> String {
    hex_encode(&Sha256::digest(key.trim().as_bytes()))
}

fn is_process_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return true;
        };
        if !output.status.success() {
            return true;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        text.contains(&format!(",\"{pid}\","))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_overlap_checks_boundaries_properly() {
        assert!(paths_overlap("d:/photos", "d:/photos"));
        assert!(paths_overlap("d:/photos", "d:/photos/a.jpg"));
        assert!(paths_overlap("d:/photos/a.jpg", "d:/photos"));
        assert!(paths_overlap("d:", "d:/work/file.txt"));
        assert!(paths_overlap("/", "/home/user/a.txt"));
        assert!(!paths_overlap("d:/doc", "d:/documents/a.txt"));
        assert!(!paths_overlap("d:/a", "e:/a"));
    }

    #[test]
    fn op_lock_guard_blocks_overlap_and_releases_on_drop() -> Result<(), String> {
        let id = random_bytes::<4>().map_err(|e| e.to_string())?;
        let dir = std::env::temp_dir().join(format!("vf-oplock-{}", hex_encode(&id)));
        let db = dir.join("vault-db.vdb");
        let target = dir.join("secret.txt");
        let folder = dir.join("folder");
        let child = folder.join("inner.txt");

        let g1 = OpLockGuard::acquire(&db, std::slice::from_ref(&target))?;
        assert!(OpLockGuard::acquire(&db, std::slice::from_ref(&target)).is_err());
        assert!(OpLockGuard::acquire(&db, std::slice::from_ref(&folder)).is_ok());

        let g2 = OpLockGuard::acquire(&db, std::slice::from_ref(&folder))?;
        assert!(OpLockGuard::acquire(&db, &[child]).is_err());
        drop(g2);
        drop(g1);

        assert!(OpLockGuard::acquire(&db, &[target]).is_ok());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
