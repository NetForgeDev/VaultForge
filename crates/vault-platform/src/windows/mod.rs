mod acl;
mod dialog;
mod sys;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::adapter::{
    APP_DIR_NAME, IntegrationConfig, PlatformAdapter, PlatformError, PlatformPaths, PlatformResult,
    validate_http_url,
};

pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROG_ID: &str = "VaultForge.Container";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "VaultForgeAgent";
const FILE_MENU_KEY: &str = r"Software\Classes\*\shell\VaultForge";
const DIR_MENU_KEY: &str = r"Software\Classes\Directory\shell\VaultForge";
const DRIVE_MENU_KEY: &str = r"Software\Classes\Drive\shell\VaultForge";

pub struct WindowsAdapter;

impl PlatformAdapter for WindowsAdapter {
    fn app_paths(&self) -> PlatformResult<PlatformPaths> {
        let base = std::env::var_os("APPDATA").ok_or(PlatformError::MissingDir("APPDATA"))?;
        Ok(PlatformPaths::from_config_dir(
            PathBuf::from(base).join(APP_DIR_NAME),
        ))
    }

    fn register_shell_integration(&self, cfg: &IntegrationConfig) -> PlatformResult<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let ext = cfg.normalized_extension();
        let exe = cfg.exe_path.display().to_string();
        let app_icon = cfg
            .icon_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| format!("{exe},0"));
        let locked_icon = cfg
            .exe_path
            .parent()
            .map(|dir| dir.join("assets").join("vaultforge-locked.ico"))
            .filter(|p| p.exists())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| app_icon.clone());

        let (ext_key, _) = hkcu.create_subkey(format!(r"Software\Classes\.{ext}"))?;
        ext_key.set_value("", &PROG_ID)?;

        let prog_path = format!(r"Software\Classes\{PROG_ID}");
        let (prog_key, _) = hkcu.create_subkey(&prog_path)?;
        prog_key.set_value("", &"VaultForge Locked Container")?;

        let (icon_key, _) = hkcu.create_subkey(format!(r"{prog_path}\DefaultIcon"))?;
        icon_key.set_value("", &locked_icon)?;

        let (open_cmd, _) = hkcu.create_subkey(format!(r"{prog_path}\shell\open\command"))?;
        open_cmd.set_value("", &format!("\"{exe}\" --unlock \"%1\""))?;

        // Show [Lock] on normal files and [Unlock] on .vfg containers without duplicate entries.
        let (vfg_menu, _) = hkcu.create_subkey(format!(r"{prog_path}\shell\VaultForge"))?;
        vfg_menu.set_value("", &"[Unlock] VaultForge")?;
        vfg_menu.set_value("Icon", &app_icon)?;
        let (vfg_cmd, _) = hkcu.create_subkey(format!(r"{prog_path}\shell\VaultForge\command"))?;
        vfg_cmd.set_value("", &format!("\"{exe}\" --unlock \"%1\""))?;

        let (file_menu, _) = hkcu.create_subkey(FILE_MENU_KEY)?;
        file_menu.set_value("", &"[Lock] VaultForge")?;
        file_menu.set_value("Icon", &app_icon)?;
        file_menu.set_value("AppliesTo", &"NOT System.FileExtension:=.vfg")?;
        let (file_cmd, _) = hkcu.create_subkey(format!(r"{FILE_MENU_KEY}\command"))?;
        file_cmd.set_value("", &format!("\"{exe}\" --context \"%1\""))?;

        register_context_menu(&hkcu, DIR_MENU_KEY, &exe, &app_icon)?;
        register_context_menu(&hkcu, DRIVE_MENU_KEY, &exe, &app_icon)?;

        self.notify_shell_changed();
        Ok(())
    }

    fn unregister_shell_integration(&self, extension: &str) -> PlatformResult<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let ext = extension.trim_start_matches('.');
        delete_tree_if_exists(&hkcu, &format!(r"Software\Classes\.{ext}"))?;
        delete_tree_if_exists(&hkcu, &format!(r"Software\Classes\{PROG_ID}"))?;
        delete_tree_if_exists(&hkcu, FILE_MENU_KEY)?;
        delete_tree_if_exists(&hkcu, DIR_MENU_KEY)?;
        delete_tree_if_exists(&hkcu, DRIVE_MENU_KEY)?;
        self.notify_shell_changed();
        Ok(())
    }

    fn set_autostart_agent(&self, agent_exe: &Path, enabled: bool) -> PlatformResult<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(RUN_KEY)?;
        if enabled {
            key.set_value(
                RUN_VALUE_NAME,
                &format!("\"{}\" --agent", agent_exe.display()),
            )?;
        } else {
            match key.delete_value(RUN_VALUE_NAME) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(PlatformError::Io(err)),
            }
        }
        Ok(())
    }

    fn idle_duration(&self) -> PlatformResult<Duration> {
        sys::query_idle_duration()
    }

    fn notify_shell_changed(&self) {
        notify_explorer_assoc_changed();
    }

    fn reveal_in_file_manager(&self, path: &Path) -> PlatformResult<()> {
        Command::new("explorer.exe")
            .arg("/select,")
            .arg(path)
            .spawn()?;
        Ok(())
    }

    fn open_url(&self, url: &str) -> PlatformResult<()> {
        validate_http_url(url)?;
        open_url_shell(url)
    }

    fn primary_screen_size(&self) -> Option<(u32, u32)> {
        sys::query_primary_screen_size()
    }

    fn set_hidden_flags(&self, path: &Path, hidden: bool, system: bool) -> PlatformResult<()> {
        sys::apply_hidden_flags(path, hidden, system)
    }

    fn get_hidden_flags(&self, path: &Path) -> Option<(bool, bool)> {
        sys::query_hidden_flags(path)
    }

    fn set_access_denied(&self, path: &Path, denied: bool) -> PlatformResult<()> {
        acl::apply_access_denied(path, denied)
    }

    fn available_disk_space(&self, path: &Path) -> Option<u64> {
        sys::query_available_disk_space(path)
    }

    fn pick_file(&self, title: &str, vault_only: bool) -> Option<PathBuf> {
        dialog::pick_file(title, vault_only)
    }

    fn pick_files(&self, title: &str, vault_only: bool) -> Vec<PathBuf> {
        dialog::pick_files(title, vault_only)
    }

    fn pick_folder(&self, title: &str) -> Option<PathBuf> {
        dialog::pick_folder(title)
    }

    fn supports_ntfs_acl(&self, path: &Path) -> bool {
        acl::is_ntfs_volume(path)
    }

    fn set_delete_protected(&self, path: &Path, protected: bool) -> PlatformResult<()> {
        acl::apply_delete_protection(path, protected)
    }

    fn set_folder_sealed_lock(&self, folder: &Path, locked: bool) -> PlatformResult<()> {
        acl::apply_folder_sealed_lock(folder, locked)
    }

    fn clear_recent_entries(&self, target: &Path) -> PlatformResult<usize> {
        Ok(sys::remove_windows_recent_links(target))
    }
}

fn register_context_menu(
    hkcu: &RegKey,
    key_path: &str,
    exe: &str,
    icon: &str,
) -> PlatformResult<()> {
    let (menu_key, _) = hkcu.create_subkey(key_path)?;
    menu_key.set_value("", &"[Lock/Unlock] VaultForge")?;
    menu_key.set_value("Icon", &icon)?;

    let (cmd_key, _) = hkcu.create_subkey(format!(r"{key_path}\command"))?;
    cmd_key.set_value("", &format!("\"{exe}\" --context \"%1\""))?;
    Ok(())
}

fn delete_tree_if_exists(hkcu: &RegKey, key_path: &str) -> PlatformResult<()> {
    match hkcu.delete_subkey_all(key_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

#[allow(unsafe_code)]
fn notify_explorer_assoc_changed() {
    use std::ptr::null;
    use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

    // SAFETY: SHCNE_ASSOCCHANGED takes null item ID list pointers and performs no caller buffer access.
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, null(), null());
    }
}

#[allow(unsafe_code)]
fn open_url_shell(url: &str) -> PlatformResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = std::ffi::OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target: Vec<u16> = std::ffi::OsStr::new(url)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `op` and `target` are valid null-terminated UTF-16 strings living for the call.
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err(PlatformError::Os(format!(
            "ShellExecuteW failed with code {}",
            res as isize
        )));
    }
    Ok(())
}

pub fn is_process_alive(pid: u32) -> bool {
    sys::is_process_alive(pid)
}

#[allow(unsafe_code)]
pub(super) fn notify_path_attributes_changed(path: &Path) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::UI::Shell::{SHCNE_ATTRIBUTES, SHCNF_PATHW, SHChangeNotify};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 path living for the duration of the call.
    unsafe {
        SHChangeNotify(
            SHCNE_ATTRIBUTES as i32,
            SHCNF_PATHW,
            wide.as_ptr().cast::<c_void>(),
            null(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_and_idle_time_work() -> PlatformResult<()> {
        let adapter = WindowsAdapter;
        let paths = adapter.app_paths()?;
        assert!(paths.db_path.ends_with("VaultForge\\vault-db.vdb"));
        let _idle = adapter.idle_duration()?;
        Ok(())
    }
}
