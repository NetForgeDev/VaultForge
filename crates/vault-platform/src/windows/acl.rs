use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use super::sys::{apply_hidden_flags, set_readonly_flag};
use super::{CREATE_NO_WINDOW, notify_path_attributes_changed};
use crate::adapter::{PlatformError, PlatformResult};

pub(super) fn apply_access_denied(path: &Path, denied: bool) -> PlatformResult<()> {
    let target = path.display().to_string();
    // Use well-known SID *S-1-1-0 (Everyone) so rules work across all Windows UI languages.
    // Omit WRITE_DAC so the owner can always remove the deny ACE without elevation.
    let status = if denied {
        let perm = if path.is_dir() {
            "*S-1-1-0:(OI)(CI)(RD,WD,AD,REA,WEA,X,DE)"
        } else {
            "*S-1-1-0:(R,W,REA,WEA,X,DE)"
        };
        Command::new("icacls")
            .args([&target, "/deny", perm])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?
    } else {
        Command::new("icacls")
            .args([&target, "/remove:d", "*S-1-1-0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?
    };
    if !status.success() {
        return Err(PlatformError::Os(format!(
            "icacls exited with status {status}"
        )));
    }
    Ok(())
}

pub(super) fn apply_delete_protection(path: &Path, protected: bool) -> PlatformResult<()> {
    if !is_ntfs_volume(path) {
        if !protected {
            return Ok(());
        }
        return Err(PlatformError::Unsupported(
            "Delete protection requires an NTFS drive (not supported on FAT32/exFAT)",
        ));
    }

    let target = path.display().to_string();
    let status = if protected {
        let perm = if path.is_dir() {
            "*S-1-1-0:(OI)(CI)(DE,DC)"
        } else {
            "*S-1-1-0:(DE)"
        };
        Command::new("icacls")
            .args([&target, "/deny", perm])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?
    } else {
        Command::new("icacls")
            .args([&target, "/remove:d", "*S-1-1-0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?
    };
    if !status.success() {
        return Err(PlatformError::Os(format!(
            "icacls delete protection failed with status {status}"
        )));
    }
    Ok(())
}

pub(super) fn apply_folder_sealed_lock(folder: &Path, locked: bool) -> PlatformResult<()> {
    if !is_ntfs_volume(folder) {
        if !locked {
            return Ok(());
        }
        return Err(PlatformError::Unsupported(
            "Folder access lock requires an NTFS drive (use Quick Vault on FAT32/exFAT)",
        ));
    }

    let target = folder.display().to_string();
    let desktop_ini = folder.join("desktop.ini");
    let desktop_ini_bak = folder.join(".vaultforge-desktop.ini.bak");

    if !locked {
        let status = Command::new("icacls")
            .args([&target, "/remove:d", "*S-1-1-0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        if !status.success() {
            return Err(PlatformError::Os(format!(
                "icacls unlock failed with status {status}"
            )));
        }
        restore_desktop_ini(folder, &desktop_ini, &desktop_ini_bak);
        notify_path_attributes_changed(folder);
        return Ok(());
    }

    // Preserve any existing custom folder icon (desktop.ini) before applying the padlock icon.
    if desktop_ini.exists() && !desktop_ini_bak.exists() {
        let _ = std::fs::copy(&desktop_ini, &desktop_ini_bak);
        let _ = apply_hidden_flags(&desktop_ini_bak, true, true);
    }

    if let Some(icon) = resolve_locked_icon_string() {
        if desktop_ini.exists() {
            let _ = apply_hidden_flags(&desktop_ini, false, false);
        }
        let ini_content = format!("[.ShellClassInfo]\r\nIconResource={icon}\r\n");
        std::fs::write(&desktop_ini, ini_content)?;
        let _ = apply_hidden_flags(&desktop_ini, true, true);
        let _ = set_readonly_flag(folder, true);
    }

    let meta_file = folder.join(".vaultforge-meta.vfg");
    for readable in [&desktop_ini, &meta_file] {
        if readable.exists() {
            let _ = apply_hidden_flags(readable, true, true);
        }
    }

    // Apply (OI)(CI) directly (no Inherit-Only flag) so opening or listing the folder itself
    // is blocked in Explorer while omitting WRITE_DAC lets VaultForge unlock without elevation.
    let status = Command::new("icacls")
        .args([&target, "/deny", "*S-1-1-0:(OI)(CI)(RD,WD,AD,REA,WEA,X,DE)"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !status.success() {
        let _ = Command::new("icacls")
            .args([&target, "/remove:d", "*S-1-1-0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        restore_desktop_ini(folder, &desktop_ini, &desktop_ini_bak);
        return Err(PlatformError::Os(
            "failed to lock folder permissions".to_owned(),
        ));
    }

    // Explicit Allow Read overrides inherited Deny so Explorer reads desktop.ini and VaultForge inspects .vaultforge-meta.vfg.
    for readable in [desktop_ini, meta_file] {
        if readable.exists() {
            let _ = Command::new("icacls")
                .args([&readable.display().to_string(), "/grant", "*S-1-1-0:R"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
    notify_path_attributes_changed(folder);
    Ok(())
}

fn restore_desktop_ini(folder: &Path, desktop_ini: &Path, backup: &Path) {
    if desktop_ini.exists() {
        let _ = apply_hidden_flags(desktop_ini, false, false);
        let _ = Command::new("icacls")
            .args([&desktop_ini.display().to_string(), "/remove:g", "*S-1-1-0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let _ = std::fs::remove_file(desktop_ini);
    }
    if backup.exists() {
        let _ = apply_hidden_flags(backup, false, false);
        if std::fs::rename(backup, desktop_ini).is_ok() {
            let _ = apply_hidden_flags(desktop_ini, true, true);
            let _ = set_readonly_flag(folder, true);
            return;
        }
    }
    let _ = set_readonly_flag(folder, false);
}

fn resolve_locked_icon_string() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let sibling = exe
        .parent()
        .map(|d| d.join("assets").join("vaultforge-locked.ico"))
        .filter(|p| p.exists());
    Some(match sibling {
        Some(ico) => format!("{},0", ico.display()),
        None => format!("{},0", exe.display()),
    })
}

#[allow(unsafe_code)]
pub(super) fn is_ntfs_volume(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Component;
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let root = match abs.components().next() {
        Some(Component::Prefix(prefix)) => {
            let s = prefix.as_os_str().to_string_lossy();
            let clean = s.trim_start_matches(r"\\?\");
            format!("{clean}\\")
        }
        _ => return false,
    };
    let wide_root: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut fs_name = [0u16; 32];
    // SAFETY: `wide_root` is null-terminated UTF-16 and `fs_name` has 32 u16 elements.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return false;
    }
    let len = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    String::from_utf16_lossy(&fs_name[..len]).eq_ignore_ascii_case("NTFS")
}
