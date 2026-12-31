use std::path::{Path, PathBuf};

use vault_core::crypto::random_bytes;
use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    ItemKind, LockResult, SealedLockOutput, UnlockSecret, measure_path_bytes, unique_numbered_path,
};
use vault_db::{HideMode, NewRecord};
use vault_platform::PlatformAdapter;

use crate::job_types::LockJob;

pub(super) const STEALTH_DIR_NAME: &str = ".vaultforge-data";

pub(super) fn build_record(
    display_name: String,
    item_kind: ItemKind,
    original_path: PathBuf,
    vault_path: PathBuf,
    job: &LockJob,
    resume_path: Option<PathBuf>,
) -> NewRecord {
    NewRecord {
        display_name,
        item_kind,
        lock_mode: job.mode,
        original_path,
        vault_path,
        profile_id: job.profile_id.clone(),
        auto_lock_secs: job.auto_lock_secs,
        hide_mode: job.hide_mode,
        obfuscate_name: job.obfuscate_name,
        create_recovery: job.create_recovery,
        reuse_recovery_key: job.reuse_recovery_key,
        delete_protected: job.delete_protected,
        resume_path,
        password_hint: job.password_hint.clone(),
    }
}

pub(super) fn make_unlock_secret(secret: &str, use_recovery: bool) -> UnlockSecret<'_> {
    if use_recovery {
        UnlockSecret::RecoveryKey(secret)
    } else {
        UnlockSecret::Password(secret)
    }
}

pub(super) fn apply_post_lock_flags(
    platform: &dyn PlatformAdapter,
    path: &Path,
    hide_mode: HideMode,
    delete_protected: bool,
) {
    match hide_mode {
        HideMode::None => {}
        HideMode::Hidden => {
            let _ = platform.set_hidden_flags(path, true, false);
        }
        HideMode::SuperHidden | HideMode::Stealth => {
            let _ = platform.set_hidden_flags(path, true, true);
        }
    }
    if delete_protected {
        let _ = platform.set_delete_protected(path, true);
    }
}

pub(super) fn hide_paused_artifacts(
    platform: &dyn PlatformAdapter,
    src: &Path,
    resume_path: &Path,
    delete_protected: bool,
) {
    let _ = platform.set_hidden_flags(src, true, true);
    let _ = platform.set_hidden_flags(resume_path, true, true);
    if delete_protected {
        let _ = platform.set_delete_protected(src, true);
        let _ = platform.set_delete_protected(resume_path, true);
    }
}

pub(super) fn unhide_paused_artifacts(
    platform: &dyn PlatformAdapter,
    src: &Path,
    resume_path: &Path,
) {
    let _ = platform.set_delete_protected(src, false);
    let _ = platform.set_delete_protected(resume_path, false);
    let _ = platform.set_hidden_flags(src, false, false);
    let _ = platform.set_hidden_flags(resume_path, false, false);
}

pub(super) fn protect_sealed_output(
    platform: &dyn PlatformAdapter,
    sealed: SealedLockOutput,
) -> LockResult {
    let _ = platform.set_hidden_flags(&sealed.stealth_root, true, true);
    let _ = platform.set_hidden_flags(&sealed.storage_dir, true, true);
    let _ = platform.set_access_denied(&sealed.storage_dir, true);
    sealed.lock_result
}

pub(super) fn preflight_disk_space(
    platform: &dyn PlatformAdapter,
    paths: &[PathBuf],
) -> Result<(), String> {
    let Some(first) = paths.first() else {
        return Ok(());
    };
    let Some(avail) = platform.available_disk_space(first) else {
        return Ok(());
    };
    let needed: u64 = paths.iter().map(|p| measure_path_bytes(p)).sum();
    if needed > avail {
        return Err(format!(
            "Not enough free space for Full AES (need ~{} MB, free ~{} MB). Try Quick Vault or Shield Lock.",
            needed / (1024 * 1024),
            avail / (1024 * 1024)
        ));
    }
    Ok(())
}

pub(super) fn target_vault_path(
    platform: &dyn PlatformAdapter,
    parent: &Path,
    stem: &str,
    hide_mode: HideMode,
    obfuscate_name: bool,
) -> Result<PathBuf, String> {
    let dir = if hide_mode == HideMode::Stealth {
        let stealth_dir = parent.join(STEALTH_DIR_NAME);
        std::fs::create_dir_all(&stealth_dir).map_err(|e| e.to_string())?;
        let _ = platform.set_hidden_flags(&stealth_dir, true, true);
        stealth_dir
    } else {
        parent.to_path_buf()
    };

    let chosen_stem = if hide_mode == HideMode::Stealth || obfuscate_name {
        random_stem().map_err(|e| e.to_string())?
    } else {
        stem.to_owned()
    };
    Ok(unique_numbered_path(
        &dir,
        &chosen_stem,
        Some(VAULT_EXTENSION),
    ))
}

pub(super) fn unlock_destination(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some(STEALTH_DIR_NAME) {
        return parent.parent().unwrap_or(parent).to_path_buf();
    }
    parent.to_path_buf()
}

pub(super) fn file_stem_or_default(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("locked_item")
        .to_owned()
}

fn random_stem() -> vault_core::VaultResult<String> {
    Ok(vault_core::crypto::hex_encode(&random_bytes::<6>()?))
}
