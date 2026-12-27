use std::io::ErrorKind;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::adapter::{
    APP_DIR_NAME, IntegrationConfig, PlatformAdapter, PlatformError, PlatformPaths, PlatformResult,
    validate_http_url,
};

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
        query_idle_duration()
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
        Command::new("cmd").args(["/C", "start", "", url]).spawn()?;
        Ok(())
    }

    fn primary_screen_size(&self) -> Option<(u32, u32)> {
        query_primary_screen_size()
    }

    fn set_hidden_flags(&self, path: &Path, hidden: bool, system: bool) -> PlatformResult<()> {
        apply_hidden_flags(path, hidden, system)
    }

    fn set_access_denied(&self, path: &Path, denied: bool) -> PlatformResult<()> {
        apply_access_denied(path, denied)
    }

    fn available_disk_space(&self, path: &Path) -> Option<u64> {
        query_available_disk_space(path)
    }

    fn pick_file(&self, title: &str, vault_only: bool) -> Option<PathBuf> {
        pick_file_dialog(title, vault_only)
    }

    fn pick_folder(&self, title: &str) -> Option<PathBuf> {
        pick_folder_dialog(title)
    }

    fn apply_dark_titlebar(&self, window_title: &str) {
        set_dwm_dark_titlebar(window_title);
    }
}

fn register_context_menu(
    hkcu: &RegKey,
    key_path: &str,
    exe: &str,
    icon: &str,
) -> PlatformResult<()> {
    let (menu_key, _) = hkcu.create_subkey(key_path)?;
    menu_key.set_value("", &"VaultForge")?;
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
fn query_idle_duration() -> PlatformResult<Duration> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    let mut info = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };

    // SAFETY: `info` is properly initialized with its exact byte size and lives for the call.
    let ok = unsafe { GetLastInputInfo(&mut info) };
    if ok == 0 {
        return Err(PlatformError::Os("GetLastInputInfo failed".to_owned()));
    }

    // SAFETY: `GetTickCount` takes no pointers and cannot fail.
    let now = unsafe { GetTickCount() };
    // Wrapping subtraction correctly handles the 49.7-day 32-bit tick rollover.
    let idle_ms = now.wrapping_sub(info.dwTime);
    Ok(Duration::from_millis(u64::from(idle_ms)))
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
fn query_primary_screen_size() -> Option<(u32, u32)> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    // SAFETY: GetSystemMetrics takes integer enum flags and cannot fail memory safety.
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    if w > 0 && h > 0 {
        Some((w as u32, h as u32))
    } else {
        None
    }
}

#[allow(unsafe_code)]
fn apply_hidden_flags(path: &Path, hidden: bool, system: bool) -> PlatformResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
        SetFileAttributesW,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string living for both calls.
    let current = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if current == INVALID_FILE_ATTRIBUTES {
        return Err(PlatformError::Os("GetFileAttributesW failed".to_owned()));
    }

    let mut attrs = current;
    if hidden {
        attrs |= FILE_ATTRIBUTE_HIDDEN;
    } else {
        attrs &= !FILE_ATTRIBUTE_HIDDEN;
    }
    if system {
        attrs |= FILE_ATTRIBUTE_SYSTEM;
    } else {
        attrs &= !FILE_ATTRIBUTE_SYSTEM;
    }

    // SAFETY: `wide` is valid and null-terminated; `attrs` preserves existing file flags.
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
    if ok == 0 {
        return Err(PlatformError::Os("SetFileAttributesW failed".to_owned()));
    }
    Ok(())
}

fn apply_access_denied(path: &Path, denied: bool) -> PlatformResult<()> {
    let target = path.display().to_string();
    // Use well-known SID *S-1-1-0 (Everyone) so rules work across all Windows UI languages.
    // Omit WRITE_DAC so the owner can always remove the deny ACE without elevation.
    let status = if denied {
        Command::new("icacls")
            .args([&target, "/deny", "*S-1-1-0:(OI)(CI)(RD,WD,AD,REA,WEA,X,DE)"])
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

#[allow(unsafe_code)]
fn query_available_disk_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let probe = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    let wide: Vec<u16> = probe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    // SAFETY: `wide` is null-terminated UTF-16 and output pointers refer to valid stack integers.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    (ok != 0).then_some(avail)
}

fn pick_file_dialog(title: &str, vault_only: bool) -> Option<PathBuf> {
    let filter = if vault_only {
        "VaultForge Containers (*.vfg)|*.vfg|All files (*.*)|*.*"
    } else {
        "All files (*.*)|*.*"
    };
    let safe_title = title.replace('\'', "");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '{safe_title}'; $d.Filter = '{filter}'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }}"
    );
    run_hidden_ps(&script)
}

fn pick_folder_dialog(title: &str) -> Option<PathBuf> {
    let safe_title = title.replace('\'', "");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '{safe_title}'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.SelectedPath) }}"
    );
    run_hidden_ps(&script)
}

fn run_hidden_ps(script: &str) -> Option<PathBuf> {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path_str = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!path_str.is_empty()).then(|| PathBuf::from(path_str))
}

#[allow(unsafe_code)]
fn set_dwm_dark_titlebar(window_title: &str) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    // Win32 COLORREF is 0x00BBGGRR: #0b1120 -> 0x0020_110b, #f8fafc -> 0x00fc_faf8.
    let caption_color: u32 = 0x0020_110b;
    let text_color: u32 = 0x00fc_faf8;
    let dark_mode: i32 = 1;

    let wide: Vec<u16> = std::ffi::OsStr::new(window_title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string living for the call.
    let hwnd = unsafe { FindWindowW(null(), wide.as_ptr()) };
    if hwnd.is_null() {
        return;
    }

    // SAFETY: Attribute pointers match the exact size of i32 / u32 expected by DWM.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption_color as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&text_color as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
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
