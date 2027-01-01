use std::path::Path;
use std::sync::atomic::Ordering;

use vault_core::format::FOLDER_META_FILE;
use vault_core::{
    ItemKind, LockMode, VaultError, folder_meta_path, inplace_full, is_locked_folder,
    is_sealed_stub, is_shield_footer, open_sealed_stub, resume_lock_file, rollback_resumed_lock,
    unlock_opened_drive_in_place, unlock_opened_folder_in_place, unlock_opened_sealed_stub,
    unlock_vault_with_progress,
};
use vault_db::NewRecord;
use vault_platform::current_platform;

use super::helpers::{
    apply_post_lock_flags, file_stem_or_default, hide_paused_artifacts, make_unlock_secret,
    unhide_paused_artifacts, unlock_destination,
};
use crate::job_types::{
    LockJobOutcome, ResumeJob, RollbackJob, UnlockBatchJob, UnlockBatchOutcome, UnlockJob,
    UnlockJobOutcome,
};
use crate::op_lock::OpLockGuard;

enum UnlockErr {
    Auth,
    Other(String),
}

impl UnlockErr {
    fn from_vault(err: VaultError) -> Self {
        if matches!(err, VaultError::AuthenticationFailed) {
            Self::Auth
        } else {
            Self::Other(err.to_string())
        }
    }
}

pub fn execute_unlock_batch(job: UnlockBatchJob) -> Result<UnlockBatchOutcome, String> {
    if job.items.is_empty() {
        return Err("No containers selected to unlock.".to_owned());
    }
    let total = job.items.len();
    if total > 1 {
        job.progress
            .files_total
            .store(total as u64, Ordering::Relaxed);
    }

    let mut unlocked = Vec::new();
    let mut auth_failed = Vec::new();
    let mut other_errors = Vec::new();

    let (batch_auto_lock, preserve_item_auto_lock) = match job.auto_lock_secs {
        Some(explicit) => (explicit, false),
        None => (None, true),
    };
    for (vault_path, delete_protected) in job.items {
        let single = UnlockJob {
            vault_path: vault_path.clone(),
            secret: job.secret.clone(),
            use_recovery: job.use_recovery,
            progress: std::sync::Arc::clone(&job.progress),
            auto_lock_secs: batch_auto_lock,
            preserve_item_auto_lock,
            delete_protected,
        };
        match run_unlock_job(single) {
            Ok(outcome) => unlocked.push(outcome),
            Err(UnlockErr::Auth) => {
                auth_failed.push(vault_path);
            }
            Err(UnlockErr::Other(err)) => {
                let name = file_stem_or_default(&vault_path);
                other_errors.push(format!("{name}: {err}"));
            }
        }
        if total > 1 {
            job.progress.files_done.fetch_add(1, Ordering::Relaxed);
        }
    }

    if unlocked.is_empty() && auth_failed.is_empty() && !other_errors.is_empty() {
        return Err(other_errors.join(" | "));
    }
    if unlocked.is_empty() && !auth_failed.is_empty() && other_errors.is_empty() && total == 1 {
        return Err(
            "authentication failed: wrong password, recovery key, or tampered data".to_owned(),
        );
    }

    Ok(UnlockBatchOutcome {
        unlocked,
        auth_failed,
        other_errors,
    })
}

fn run_unlock_job(job: UnlockJob) -> Result<UnlockJobOutcome, UnlockErr> {
    let platform = current_platform();
    let _guard = platform
        .app_paths()
        .ok()
        .map(|p| OpLockGuard::acquire(&p.db_path, std::slice::from_ref(&job.vault_path)))
        .transpose()
        .map_err(UnlockErr::Other)?;
    let dest_dir = unlock_destination(&job.vault_path);
    let is_folder_lock = is_locked_folder(&job.vault_path)
        || job
            .vault_path
            .file_name()
            .is_some_and(|n| n == FOLDER_META_FILE);
    let flag_target = if is_folder_lock && !job.vault_path.is_dir() {
        job.vault_path.parent().unwrap_or(&dest_dir)
    } else {
        job.vault_path.as_path()
    };
    let prev_hidden = platform.get_hidden_flags(flag_target);
    let _ = platform.set_delete_protected(flag_target, false);
    let _ = platform.set_access_denied(flag_target, false);
    let _ = platform.set_hidden_flags(flag_target, false, false);
    let make_secret = || make_unlock_secret(&job.secret, job.use_recovery);
    let restore_delete_protection = |path: &Path| {
        if job.delete_protected {
            let _ = platform.set_delete_protected(path, true);
        }
    };
    let restore_hidden = |path: &Path| {
        if let Some((h, s)) = prev_hidden
            && (h || s)
        {
            let _ = platform.set_hidden_flags(path, h, s);
        }
    };

    let (unlocked, lock_mode) = if is_folder_lock {
        let folder = flag_target.to_path_buf();
        let meta_path = folder_meta_path(&folder);
        let _ = platform.set_folder_sealed_lock(&folder, false);
        let stub = match open_sealed_stub(&meta_path, make_secret()) {
            Ok(s) => s,
            Err(err) => {
                if platform.supports_ntfs_acl(&folder) {
                    let _ = platform.set_folder_sealed_lock(&folder, true);
                } else {
                    restore_delete_protection(&folder);
                }
                restore_hidden(&folder);
                return Err(UnlockErr::from_vault(err));
            }
        };
        let mode = stub.lock_mode();
        match unlock_opened_folder_in_place(&folder, stub, Some(&job.progress)) {
            Ok(res) => (res, mode),
            Err(err) => {
                if platform.supports_ntfs_acl(&folder) {
                    let _ = platform.set_folder_sealed_lock(&folder, true);
                } else {
                    restore_delete_protection(&folder);
                }
                restore_hidden(&folder);
                return Err(UnlockErr::from_vault(err));
            }
        }
    } else if is_shield_footer(&job.vault_path) {
        match unlock_vault_with_progress(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        ) {
            Ok(res) => (res, LockMode::ShieldAcl),
            Err(err) => {
                // `set_access_denied` already denies DE on NTFS; avoid stacking a duplicate ACE.
                if platform.supports_ntfs_acl(&job.vault_path) {
                    let _ = platform.set_access_denied(&job.vault_path, true);
                } else {
                    restore_delete_protection(&job.vault_path);
                }
                restore_hidden(&job.vault_path);
                return Err(UnlockErr::from_vault(err));
            }
        }
    } else if is_sealed_stub(&job.vault_path) {
        let stub = match open_sealed_stub(&job.vault_path, make_secret()) {
            Ok(s) => s,
            Err(err) => {
                restore_delete_protection(&job.vault_path);
                restore_hidden(&job.vault_path);
                return Err(UnlockErr::from_vault(err));
            }
        };
        let mode = stub.lock_mode();
        if stub.is_in_place() && stub.is_drive_root() {
            let subdirs = stub.in_place_drive_subdirs();
            let top_files = stub.in_place_drive_files();
            for sub in &subdirs {
                let _ = platform.set_folder_sealed_lock(sub, false);
            }
            for file in &top_files {
                let _ = platform.set_access_denied(file, false);
            }
            match unlock_opened_drive_in_place(stub, Some(&job.progress)) {
                Ok(res) => (res, mode),
                Err(err) => {
                    if platform.supports_ntfs_acl(&job.vault_path) {
                        for sub in &subdirs {
                            let _ = platform.set_folder_sealed_lock(sub, true);
                        }
                        if mode == LockMode::ShieldAcl {
                            for file in &top_files {
                                let _ = platform.set_access_denied(file, true);
                            }
                        } else if job.delete_protected {
                            for file in &top_files {
                                let _ = platform.set_delete_protected(file, true);
                            }
                        }
                    }
                    restore_delete_protection(&job.vault_path);
                    restore_hidden(&job.vault_path);
                    return Err(UnlockErr::from_vault(err));
                }
            }
        } else {
            let storage_dir = stub.storage_dir();
            let _ = platform.set_access_denied(&storage_dir, false);
            let _ = platform.set_hidden_flags(&storage_dir, false, false);
            match unlock_opened_sealed_stub(stub, &dest_dir, Some(&job.progress)) {
                Ok(res) => (res, mode),
                Err(err) => {
                    let _ = platform.set_access_denied(&storage_dir, true);
                    let _ = platform.set_hidden_flags(&storage_dir, true, true);
                    restore_delete_protection(&job.vault_path);
                    restore_hidden(&job.vault_path);
                    return Err(UnlockErr::from_vault(err));
                }
            }
        }
    } else if inplace_full::is_full_in_place_footer(&job.vault_path) {
        match inplace_full::unlock_file_in_place(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        ) {
            Ok(res) => (res, LockMode::FullStream),
            Err(err) => {
                restore_delete_protection(&job.vault_path);
                restore_hidden(&job.vault_path);
                return Err(UnlockErr::from_vault(err));
            }
        }
    } else {
        match unlock_vault_with_progress(
            &job.vault_path,
            &dest_dir,
            make_secret(),
            true,
            Some(&job.progress),
        ) {
            Ok(res) => (res, LockMode::FullStream),
            Err(err) => {
                restore_delete_protection(&job.vault_path);
                restore_hidden(&job.vault_path);
                return Err(UnlockErr::from_vault(err));
            }
        }
    };

    let relock_password = (!job.use_recovery).then(|| job.secret.clone());
    Ok(UnlockJobOutcome {
        message: format!("Unlocked to {}", unlocked.restored_path.display()),
        vault_path: job.vault_path,
        restored_path: unlocked.restored_path,
        auto_lock_secs: job.auto_lock_secs,
        preserve_item_auto_lock: job.preserve_item_auto_lock,
        relock_password,
        display_name: unlocked.metadata.original_name,
        item_kind: unlocked.metadata.item_kind,
        lock_mode,
    })
}

pub fn execute_resume_job(job: ResumeJob) -> Result<LockJobOutcome, String> {
    let platform = current_platform();
    let _guard = platform
        .app_paths()
        .ok()
        .map(|p| {
            OpLockGuard::acquire(
                &p.db_path,
                &[job.source_path.clone(), job.resume_path.clone()],
            )
        })
        .transpose()?;
    unhide_paused_artifacts(platform.as_ref(), &job.source_path, &job.resume_path);

    let secret = make_unlock_secret(&job.secret, job.use_recovery);
    match resume_lock_file(
        &job.source_path,
        &job.resume_path,
        secret,
        Some(&job.progress),
    ) {
        Ok(res) => {
            apply_post_lock_flags(
                platform.as_ref(),
                &res.vault_path,
                job.hide_mode,
                job.delete_protected,
            );
            let vp = res.vault_path.clone();
            let stem = job
                .source_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("resumed_item")
                .to_owned();
            Ok(LockJobOutcome {
                message: format!("Resumed and locked {}.", vp.display()),
                recovery_key: None,
                recovery_key_changed: false,
                new_records: vec![(
                    NewRecord {
                        display_name: stem,
                        item_kind: ItemKind::File,
                        lock_mode: LockMode::FullStream,
                        original_path: job.source_path,
                        vault_path: vp.clone(),
                        profile_id: job.profile_id,
                        auto_lock_secs: job.auto_lock_secs,
                        hide_mode: job.hide_mode,
                        obfuscate_name: job.obfuscate_name,
                        create_recovery: job.create_recovery,
                        reuse_recovery_key: job.reuse_recovery_key,
                        delete_protected: job.delete_protected,
                        resume_path: None,
                        password_hint: job.password_hint,
                    },
                    None,
                )],
                first_vault_path: Some(vp),
                is_paused: false,
                failed_notes: Vec::new(),
            })
        }
        Err(VaultError::Paused {
            resume_path,
            completed_chunks,
            total_chunks,
            ..
        }) => {
            hide_paused_artifacts(
                platform.as_ref(),
                &job.source_path,
                &resume_path,
                job.delete_protected,
            );
            Ok(LockJobOutcome {
                message: format!("Paused & saved ({completed_chunks}/{total_chunks} chunks)."),
                recovery_key: None,
                recovery_key_changed: false,
                new_records: Vec::new(),
                first_vault_path: None,
                is_paused: true,
                failed_notes: Vec::new(),
            })
        }
        Err(err) => {
            if job.resume_path.exists() {
                hide_paused_artifacts(
                    platform.as_ref(),
                    &job.source_path,
                    &job.resume_path,
                    job.delete_protected,
                );
            }
            Err(err.to_string())
        }
    }
}

pub fn execute_rollback_job(job: RollbackJob) -> Result<String, String> {
    let platform = current_platform();
    let _guard = platform
        .app_paths()
        .ok()
        .map(|p| {
            OpLockGuard::acquire(
                &p.db_path,
                &[job.source_path.clone(), job.resume_path.clone()],
            )
        })
        .transpose()?;
    unhide_paused_artifacts(platform.as_ref(), &job.source_path, &job.resume_path);
    let secret = make_unlock_secret(&job.secret, job.use_recovery);
    if let Err(err) = rollback_resumed_lock(&job.source_path, &job.resume_path, secret) {
        hide_paused_artifacts(
            platform.as_ref(),
            &job.source_path,
            &job.resume_path,
            job.delete_protected,
        );
        return Err(err.to_string());
    }
    Ok(format!("Rolled back to {}", job.source_path.display()))
}
