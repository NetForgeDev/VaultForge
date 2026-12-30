use std::path::{Path, PathBuf};

use vault_core::crypto::random_bytes;
use vault_core::format::{FOLDER_META_FILE, VAULT_EXTENSION};
use vault_core::{
    ItemKind, KdfParams, LockMode, LockOptions, LockResult, SealedLockOutput, UnlockSecret,
    VaultError, folder_meta_path, inplace_full, inspect_resume, is_drive_root, is_locked_folder,
    is_sealed_stub, is_shield_footer, lock_bundle_with_progress, lock_drive_in_place,
    lock_folder_in_place, lock_path, lock_sealed_path, lock_shield_file_in_place, open_sealed_stub,
    resume_lock_file, resume_sibling_path, rollback_resumed_lock, unlock_folder_in_place,
    unlock_opened_drive_in_place, unlock_opened_folder_in_place, unlock_opened_sealed_stub,
    unlock_vault_with_progress,
};
use vault_db::{HideMode, NewRecord};

use crate::job_types::{
    LockJob, LockJobOutcome, ResumeJob, RollbackJob, UnlockBatchJob, UnlockBatchOutcome, UnlockJob,
    UnlockJobOutcome,
};
use crate::op_lock::{OpLockGuard, hash_recovery_key};
use vault_platform::{PlatformAdapter, current_platform};

pub(crate) const STEALTH_DIR_NAME: &str = ".vaultforge-data";

enum LockTarget {
    File,
    Folder,
    Drive,
}

pub fn execute_lock_job(mut job: LockJob) -> Result<LockJobOutcome, String> {
    let platform = current_platform();
    validate_lock_preflight(platform.as_ref(), &job)?;

    let opts = LockOptions {
        password: &job.secret,
        mode: job.mode,
        create_recovery_key: job.create_recovery,
        kdf: KdfParams::default(),
        remove_source: true,
        chunk_size: vault_core::format::DEFAULT_CHUNK_SIZE,
        quick_header_bytes: job.quick_header_bytes,
        fixed_recovery_key: None,
    };

    let skipped_note = if job.skipped_already_locked > 0 {
        format!(" (skipped {} already locked)", job.skipped_already_locked)
    } else {
        String::new()
    };

    if job.bundle_multi && job.paths.len() > 1 {
        return execute_bundle_lock(platform.as_ref(), &job, &opts, &skipped_note);
    }

    let paths = std::mem::take(&mut job.paths);
    let count = paths.len();
    let db_path = platform.app_paths().ok().map(|p| p.db_path);
    let mut generated_keys: Vec<(String, zeroize::Zeroizing<String>)> = Vec::new();
    let mut recovery_key_changed = false;
    let mut new_records = Vec::new();
    let mut failed_notes = Vec::new();

    for src in paths {
        let target = classify_target(&src);
        let (parent, stem, display_name, kind) = describe_target(&src, &target);
        let _guard = match db_path
            .as_deref()
            .map(|db| OpLockGuard::acquire(db, std::slice::from_ref(&src)))
            .transpose()
        {
            Ok(g) => g,
            Err(err) => {
                failed_notes.push(format!("{display_name}: {err}"));
                continue;
            }
        };
        if matches!(target, LockTarget::File) {
            let rp = resume_sibling_path(&src);
            if rp.exists() && inspect_resume(&rp).is_ok() {
                failed_notes.push(format!(
                    "{display_name}: interrupted lock checkpoint (.vfg-resume) found; resume or rollback it from Dashboard first."
                ));
                continue;
            }
        }
        let vault_path = if matches!(target, LockTarget::Drive) {
            // Keep whole-drive stubs directly at `<root>/Drive.vfg` so unlock and detection agree.
            src.join(format!("Drive.{VAULT_EXTENSION}"))
        } else {
            match target_vault_path(
                platform.as_ref(),
                parent,
                &stem,
                job.hide_mode,
                job.obfuscate_name,
            ) {
                Ok(vp) => vp,
                Err(err) => {
                    failed_notes.push(format!("{display_name}: {err}"));
                    continue;
                }
            }
        };

        let item_opts = LockOptions {
            fixed_recovery_key: if job.create_recovery {
                job.existing_recovery_keys.get(&src).map(|k| k.as_str())
            } else {
                None
            },
            ..opts
        };
        let (res, record_vault_path) = match dispatch_lock_single(
            platform.as_ref(),
            &src,
            &vault_path,
            &target,
            &job,
            &item_opts,
        ) {
            Ok(pair) => pair,
            Err(VaultError::Paused {
                resume_path,
                completed_chunks,
                total_chunks,
                recovery_key,
            }) => {
                hide_paused_artifacts(platform.as_ref(), &src, &resume_path, job.delete_protected);
                let paused_rk = recovery_key.map(vault_core::RedactedSecret::into_inner);
                if let Some(rk) = &paused_rk {
                    if is_recovery_key_new(rk.as_str(), job.last_shown_rk_hashes.get(&src)) {
                        recovery_key_changed = true;
                    }
                    generated_keys.push((display_name.clone(), rk.clone()));
                }
                new_records.push((
                    build_record(display_name, kind, src, vault_path, &job, Some(resume_path)),
                    paused_rk,
                ));
                return Ok(LockJobOutcome {
                    message: format!(
                        "Paused & saved ({completed_chunks}/{total_chunks} chunks). Resume anytime from Dashboard."
                    ),
                    recovery_key: format_generated_keys(&generated_keys),
                    recovery_key_changed,
                    new_records,
                    first_vault_path: None,
                    is_paused: true,
                    failed_notes,
                });
            }
            Err(err) => {
                failed_notes.push(format!("{display_name}: {err}"));
                continue;
            }
        };

        apply_post_lock_flags(
            platform.as_ref(),
            &record_vault_path,
            job.hide_mode,
            job.delete_protected,
        );
        if job.clear_recent_on_lock {
            let _ = platform.clear_recent_entries(&src);
        }
        let item_rk = res.recovery_key.clone();
        if let Some(rk) = res.recovery_key {
            if is_recovery_key_new(rk.as_str(), job.last_shown_rk_hashes.get(&src)) {
                recovery_key_changed = true;
            }
            generated_keys.push((display_name.clone(), rk));
        }
        new_records.push((
            build_record(display_name, kind, src, record_vault_path, &job, None),
            item_rk,
        ));
    }

    if new_records.is_empty() && !failed_notes.is_empty() {
        return Err(failed_notes.join(" | "));
    }

    let ok_count = new_records.len();
    let message = if failed_notes.is_empty() {
        format!("Locked {ok_count} item(s){skipped_note}.")
    } else {
        format!(
            "Locked {ok_count}/{count} item(s){skipped_note}. Failed: {}",
            failed_notes.join(" | ")
        )
    };
    let first_vault_path = new_records.first().map(|(r, _)| r.vault_path.clone());
    Ok(LockJobOutcome {
        message,
        recovery_key: format_generated_keys(&generated_keys),
        recovery_key_changed,
        new_records,
        first_vault_path,
        is_paused: false,
        failed_notes,
    })
}

fn is_recovery_key_new(key: &str, last_shown_hash: Option<&String>) -> bool {
    let current = hash_recovery_key(key);
    last_shown_hash.is_none_or(|prev| prev != &current)
}

fn format_generated_keys(
    keys: &[(String, zeroize::Zeroizing<String>)],
) -> Option<zeroize::Zeroizing<String>> {
    match keys {
        [] => None,
        [(_, single)] => Some(single.clone()),
        many => {
            let joined = many
                .iter()
                .map(|(name, key)| format!("{name}: {}", key.as_str()))
                .collect::<Vec<_>>()
                .join("  |  ");
            Some(zeroize::Zeroizing::new(joined))
        }
    }
}

pub fn execute_unlock_batch(job: UnlockBatchJob) -> Result<UnlockBatchOutcome, String> {
    use std::sync::atomic::Ordering;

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

    for (vault_path, delete_protected) in job.items {
        let single = UnlockJob {
            vault_path: vault_path.clone(),
            secret: job.secret.clone(),
            use_recovery: job.use_recovery,
            progress: std::sync::Arc::clone(&job.progress),
            auto_lock_secs: job.auto_lock_secs,
            delete_protected,
        };
        match run_unlock_job(single) {
            Ok(outcome) => unlocked.push(outcome),
            Err(UnlockErr::Auth(_)) => {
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

enum UnlockErr {
    Auth(String),
    Other(String),
}

impl UnlockErr {
    fn from_vault(err: VaultError) -> Self {
        let msg = err.to_string();
        if matches!(err, VaultError::AuthenticationFailed) {
            Self::Auth(msg)
        } else {
            Self::Other(msg)
        }
    }

    fn into_message(self) -> String {
        match self {
            Self::Auth(m) | Self::Other(m) => m,
        }
    }
}

#[allow(dead_code)]
pub fn execute_unlock_job(job: UnlockJob) -> Result<UnlockJobOutcome, String> {
    run_unlock_job(job).map_err(UnlockErr::into_message)
}

fn run_unlock_job(job: UnlockJob) -> Result<UnlockJobOutcome, UnlockErr> {
    let platform = current_platform();
    let _guard = platform
        .app_paths()
        .ok()
        .map(|p| OpLockGuard::acquire(&p.db_path, std::slice::from_ref(&job.vault_path)))
        .transpose()
        .map_err(UnlockErr::Other)?;
    let prev_hidden = platform.get_hidden_flags(&job.vault_path);
    let _ = platform.set_delete_protected(&job.vault_path, false);
    let _ = platform.set_access_denied(&job.vault_path, false);
    let _ = platform.set_hidden_flags(&job.vault_path, false, false);
    let dest_dir = unlock_destination(&job.vault_path);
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

    let (unlocked, lock_mode) = if is_locked_folder(&job.vault_path)
        || job
            .vault_path
            .file_name()
            .is_some_and(|n| n == FOLDER_META_FILE)
    {
        let folder = if job.vault_path.is_dir() {
            job.vault_path.clone()
        } else {
            job.vault_path.parent().unwrap_or(&dest_dir).to_path_buf()
        };
        let meta_path = folder_meta_path(&folder);
        let _ = platform.set_delete_protected(&folder, false);
        let _ = platform.set_folder_sealed_lock(&folder, false);
        let _ = platform.set_hidden_flags(&folder, false, false);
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
            for sub in &subdirs {
                let _ = platform.set_folder_sealed_lock(sub, false);
            }
            match unlock_opened_drive_in_place(stub, Some(&job.progress)) {
                Ok(res) => (res, mode),
                Err(err) => {
                    if platform.supports_ntfs_acl(&job.vault_path) {
                        for sub in &subdirs {
                            let _ = platform.set_folder_sealed_lock(sub, true);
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
                hide_paused_artifacts(platform.as_ref(), &job.source_path, &job.resume_path, false);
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
        hide_paused_artifacts(platform.as_ref(), &job.source_path, &job.resume_path, false);
        return Err(err.to_string());
    }
    Ok(format!("Rolled back to {}", job.source_path.display()))
}

fn validate_lock_preflight(platform: &dyn PlatformAdapter, job: &LockJob) -> Result<(), String> {
    if job.bundle_multi && job.paths.iter().any(|p| is_drive_root(p)) {
        return Err(
            "Cannot pack whole drives into one container. Uncheck bundling to lock each drive in place."
                .to_owned(),
        );
    }
    for path in &job.paths {
        if job.delete_protected && cfg!(target_os = "windows") && !platform.supports_ntfs_acl(path)
        {
            return Err(format!(
                "Delete protection requires an NTFS drive ({}).",
                path.display()
            ));
        }
        if is_drive_root(path) && job.mode == LockMode::FullStream {
            return Err(
                "Whole-drive locking requires Quick Vault or Shield Lock (Full AES needs 2x drive space)."
                    .to_owned(),
            );
        }
        if job.mode == LockMode::ShieldAcl
            && (is_drive_root(path) || (path.is_dir() && job.hide_mode != HideMode::Stealth))
            && !platform.supports_ntfs_acl(path)
        {
            return Err(format!(
                "Shield Lock on folders/drives requires an NTFS drive ({}).",
                path.display()
            ));
        }
    }
    if job.mode == LockMode::FullStream
        && (job.bundle_multi || job.paths.iter().any(|p| p.is_dir()))
    {
        preflight_disk_space(platform, &job.paths)?;
    }
    Ok(())
}

fn execute_bundle_lock(
    platform: &dyn PlatformAdapter,
    job: &LockJob,
    opts: &LockOptions<'_>,
    skipped_note: &str,
) -> Result<LockJobOutcome, String> {
    let _guard = platform
        .app_paths()
        .ok()
        .map(|p| OpLockGuard::acquire(&p.db_path, &job.paths))
        .transpose()?;
    for p in &job.paths {
        let rp = resume_sibling_path(p);
        if rp.exists() && inspect_resume(&rp).is_ok() {
            return Err(format!(
                "{}: interrupted lock checkpoint (.vfg-resume) found; resume or rollback it from Dashboard first.",
                p.display()
            ));
        }
    }
    let refs: Vec<&Path> = job.paths.iter().map(PathBuf::as_path).collect();
    let parent = job.paths[0].parent().unwrap_or_else(|| Path::new("."));
    let vault_path = target_vault_path(
        platform,
        parent,
        "VaultBundle",
        job.hide_mode,
        job.obfuscate_name,
    )?;
    let bundle_opts = LockOptions {
        mode: LockMode::FullStream,
        ..*opts
    };
    let res = lock_bundle_with_progress(
        &refs,
        &vault_path,
        ItemKind::Bundle,
        &bundle_opts,
        Some(&job.progress),
    )
    .map_err(|e| e.to_string())?;
    apply_post_lock_flags(
        platform,
        &res.vault_path,
        job.hide_mode,
        job.delete_protected,
    );
    if job.clear_recent_on_lock {
        for p in &job.paths {
            let _ = platform.clear_recent_entries(p);
        }
    }
    let item_rk = res.recovery_key.clone();
    let recovery_key_changed = item_rk.is_some();
    let first_vault_path = Some(res.vault_path.clone());
    let rec = build_record(
        "VaultBundle".to_owned(),
        ItemKind::Bundle,
        parent.to_path_buf(),
        res.vault_path,
        job,
        None,
    );
    Ok(LockJobOutcome {
        message: format!("Locked all selected items into one container{skipped_note}."),
        recovery_key: res.recovery_key,
        recovery_key_changed,
        new_records: vec![(rec, item_rk)],
        first_vault_path,
        is_paused: false,
        failed_notes: Vec::new(),
    })
}

fn dispatch_lock_single(
    platform: &dyn PlatformAdapter,
    src: &Path,
    vault_path: &Path,
    target: &LockTarget,
    job: &LockJob,
    opts: &LockOptions<'_>,
) -> Result<(LockResult, PathBuf), VaultError> {
    match (target, job.mode) {
        (LockTarget::Drive, _) => {
            let (lock_res, subdirs) =
                lock_drive_in_place(src, vault_path, opts, Some(&job.progress))?;
            if platform.supports_ntfs_acl(src) {
                for sub in &subdirs {
                    let _ = platform.set_folder_sealed_lock(sub, true);
                }
            }
            let vp = lock_res.vault_path.clone();
            Ok((lock_res, vp))
        }
        (LockTarget::Folder, LockMode::ShieldAcl | LockMode::QuickHeader)
            if job.hide_mode == HideMode::Stealth =>
        {
            let sealed = lock_sealed_path(src, vault_path, opts, Some(&job.progress))?;
            let lr = protect_sealed_output(platform, sealed);
            let vp = lr.vault_path.clone();
            Ok((lr, vp))
        }
        (LockTarget::Folder, LockMode::ShieldAcl | LockMode::QuickHeader) => {
            let lock_res = lock_folder_in_place(src, opts, Some(&job.progress))?;
            if platform.supports_ntfs_acl(src)
                && let Err(err) = platform.set_folder_sealed_lock(src, true)
            {
                // Roll back so the folder is never left half-locked without ACL protection.
                let _ = unlock_folder_in_place(src, UnlockSecret::Password(opts.password), None);
                return Err(VaultError::InvalidPath(err.to_string()));
            }
            Ok((lock_res, src.to_path_buf()))
        }
        (LockTarget::Folder, LockMode::FullStream) => {
            let lock_res = lock_bundle_with_progress(
                &[src],
                vault_path,
                ItemKind::Directory,
                opts,
                Some(&job.progress),
            )?;
            let vp = lock_res.vault_path.clone();
            Ok((lock_res, vp))
        }
        (LockTarget::File, LockMode::ShieldAcl) => {
            let lock_res = lock_shield_file_in_place(src, vault_path, opts)?;
            let vp = lock_res.vault_path.clone();
            if platform.supports_ntfs_acl(&vp) {
                let _ = platform.set_access_denied(&vp, true);
            }
            Ok((lock_res, vp))
        }
        (LockTarget::File, LockMode::FullStream) => {
            let lock_res =
                inplace_full::lock_file_in_place(src, vault_path, opts, Some(&job.progress))?;
            let vp = lock_res.vault_path.clone();
            Ok((lock_res, vp))
        }
        (LockTarget::File, LockMode::QuickHeader) => {
            let lock_res = lock_path(src, vault_path, opts)?;
            let vp = lock_res.vault_path.clone();
            Ok((lock_res, vp))
        }
    }
}

fn classify_target(src: &Path) -> LockTarget {
    if is_drive_root(src) {
        LockTarget::Drive
    } else if src.is_dir() {
        LockTarget::Folder
    } else {
        LockTarget::File
    }
}

fn describe_target<'a>(src: &'a Path, target: &LockTarget) -> (&'a Path, String, String, ItemKind) {
    match target {
        LockTarget::Drive => (
            src,
            "Drive".to_owned(),
            format!("Drive ({})", src.display()),
            ItemKind::Bundle,
        ),
        LockTarget::Folder => {
            let stem = file_stem_or_default(src);
            (
                src.parent().unwrap_or_else(|| Path::new(".")),
                stem.clone(),
                stem,
                ItemKind::Directory,
            )
        }
        LockTarget::File => {
            let stem = file_stem_or_default(src);
            (
                src.parent().unwrap_or_else(|| Path::new(".")),
                stem.clone(),
                stem,
                ItemKind::File,
            )
        }
    }
}

fn build_record(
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
    }
}

fn make_unlock_secret(secret: &str, use_recovery: bool) -> UnlockSecret<'_> {
    if use_recovery {
        UnlockSecret::RecoveryKey(secret)
    } else {
        UnlockSecret::Password(secret)
    }
}

fn apply_post_lock_flags(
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

fn hide_paused_artifacts(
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

fn unhide_paused_artifacts(platform: &dyn PlatformAdapter, src: &Path, resume_path: &Path) {
    let _ = platform.set_delete_protected(src, false);
    let _ = platform.set_delete_protected(resume_path, false);
    let _ = platform.set_hidden_flags(src, false, false);
    let _ = platform.set_hidden_flags(resume_path, false, false);
}

fn protect_sealed_output(platform: &dyn PlatformAdapter, sealed: SealedLockOutput) -> LockResult {
    let _ = platform.set_hidden_flags(&sealed.stealth_root, true, true);
    let _ = platform.set_hidden_flags(&sealed.storage_dir, true, true);
    let _ = platform.set_access_denied(&sealed.storage_dir, true);
    sealed.lock_result
}

fn preflight_disk_space(platform: &dyn PlatformAdapter, paths: &[PathBuf]) -> Result<(), String> {
    let Some(first) = paths.first() else {
        return Ok(());
    };
    let Some(avail) = platform.available_disk_space(first) else {
        return Ok(());
    };
    let needed: u64 = paths.iter().map(|p| path_size(p)).sum();
    if needed > avail {
        return Err(format!(
            "Not enough free space for Full AES (need ~{} MB, free ~{} MB). Try Quick Vault or Shield Lock.",
            needed / (1024 * 1024),
            avail / (1024 * 1024)
        ));
    }
    Ok(())
}

fn path_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| path_size(&e.path()))
        .fold(0u64, u64::saturating_add)
}

fn target_vault_path(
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
    Ok(unique_vault_path(&dir, &chosen_stem))
}

fn unlock_destination(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some(STEALTH_DIR_NAME) {
        return parent.parent().unwrap_or(parent).to_path_buf();
    }
    parent.to_path_buf()
}

fn file_stem_or_default(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("locked_item")
        .to_owned()
}

fn random_stem() -> vault_core::VaultResult<String> {
    Ok(vault_core::crypto::hex_encode(&random_bytes::<6>()?))
}

fn unique_vault_path(dir: &Path, stem: &str) -> PathBuf {
    let base = dir.join(format!("{stem}.{VAULT_EXTENSION}"));
    if !base.exists() {
        return base;
    }
    for n in 1..1000 {
        let candidate = dir.join(format!("{stem} ({n}).{VAULT_EXTENSION}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    base
}
