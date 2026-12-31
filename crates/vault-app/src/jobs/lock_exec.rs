use std::path::{Path, PathBuf};

use vault_core::format::VAULT_EXTENSION;
use vault_core::{
    ItemKind, KdfParams, LockMode, LockOptions, LockResult, UnlockSecret, VaultError, inplace_full,
    inspect_resume, is_drive_root, lock_bundle_with_progress, lock_drive_in_place,
    lock_folder_in_place, lock_path, lock_sealed_path, lock_shield_file_in_place,
    resume_sibling_path, unlock_folder_in_place,
};
use vault_db::HideMode;
use vault_platform::{PlatformAdapter, current_platform};

use super::helpers::{
    apply_post_lock_flags, build_record, file_stem_or_default, hide_paused_artifacts,
    preflight_disk_space, protect_sealed_output, target_vault_path,
};
use crate::job_types::{LockJob, LockJobOutcome};
use crate::op_lock::{OpLockGuard, hash_recovery_key};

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
        password_hint: job.password_hint.as_deref(),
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

        // Avoid stacking a duplicate DE deny ACE on paths already protected by sealed/shield NTFS ACLs.
        let has_ntfs_acl = platform.supports_ntfs_acl(&record_vault_path);
        let already_acl_protected = has_ntfs_acl
            && ((matches!(
                (&target, job.mode),
                (
                    LockTarget::Folder,
                    LockMode::ShieldAcl | LockMode::QuickHeader
                )
            ) && job.hide_mode != HideMode::Stealth)
                || matches!((&target, job.mode), (LockTarget::File, LockMode::ShieldAcl)));
        apply_post_lock_flags(
            platform.as_ref(),
            &record_vault_path,
            job.hide_mode,
            job.delete_protected && !already_acl_protected,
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
            let (lock_res, subdirs, top_files) =
                lock_drive_in_place(src, vault_path, opts, Some(&job.progress))?;
            if platform.supports_ntfs_acl(src) {
                for sub in &subdirs {
                    let _ = platform.set_folder_sealed_lock(sub, true);
                }
                if job.mode == LockMode::ShieldAcl {
                    for file in &top_files {
                        let _ = platform.set_access_denied(file, true);
                    }
                } else if job.delete_protected {
                    for file in &top_files {
                        let _ = platform.set_delete_protected(file, true);
                    }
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
