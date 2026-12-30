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
        open_url_shell(url)
    }

    fn primary_screen_size(&self) -> Option<(u32, u32)> {
        query_primary_screen_size()
    }

    fn set_hidden_flags(&self, path: &Path, hidden: bool, system: bool) -> PlatformResult<()> {
        apply_hidden_flags(path, hidden, system)
    }

    fn get_hidden_flags(&self, path: &Path) -> Option<(bool, bool)> {
        query_hidden_flags(path)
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

    fn supports_ntfs_acl(&self, path: &Path) -> bool {
        is_ntfs_volume(path)
    }

    fn set_delete_protected(&self, path: &Path, protected: bool) -> PlatformResult<()> {
        apply_delete_protection(path, protected)
    }

    fn set_folder_sealed_lock(&self, folder: &Path, locked: bool) -> PlatformResult<()> {
        apply_folder_sealed_lock(folder, locked)
    }

    fn clear_recent_entries(&self, target: &Path) -> PlatformResult<usize> {
        Ok(remove_windows_recent_links(target))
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

#[allow(unsafe_code)]
fn notify_path_attributes_changed(path: &Path) {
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

#[allow(unsafe_code)]
fn query_hidden_flags(path: &Path) -> Option<(bool, bool)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string living for the call.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return None;
    }
    Some((
        (attrs & FILE_ATTRIBUTE_HIDDEN) != 0,
        (attrs & FILE_ATTRIBUTE_SYSTEM) != 0,
    ))
}

fn apply_access_denied(path: &Path, denied: bool) -> PlatformResult<()> {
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

fn apply_delete_protection(path: &Path, protected: bool) -> PlatformResult<()> {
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

fn apply_folder_sealed_lock(folder: &Path, locked: bool) -> PlatformResult<()> {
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
fn set_readonly_flag(path: &Path, readonly: bool) -> PlatformResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_READONLY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is null-terminated UTF-16 living for both Win32 calls.
    let current = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if current == INVALID_FILE_ATTRIBUTES {
        return Err(PlatformError::Os("GetFileAttributesW failed".to_owned()));
    }
    let attrs = if readonly {
        current | FILE_ATTRIBUTE_READONLY
    } else {
        current & !FILE_ATTRIBUTE_READONLY
    };
    // SAFETY: `wide` is valid and null-terminated.
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
    if ok == 0 {
        return Err(PlatformError::Os("SetFileAttributesW failed".to_owned()));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn is_ntfs_volume(path: &Path) -> bool {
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

fn remove_windows_recent_links(target: &Path) -> usize {
    // Drive roots have no filename; matching "e:\" inside .lnk files would delete unrelated docs.
    if target.file_name().is_none() {
        return 0;
    }
    let Some(appdata) = std::env::var_os("APPDATA") else {
        return 0;
    };
    let recent_dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Recent");
    let Ok(entries) = std::fs::read_dir(recent_dir) else {
        return 0;
    };

    let full_lower = target.to_string_lossy().to_ascii_lowercase();
    let full_ascii = full_lower.as_bytes();
    let full_utf16: Vec<u8> = full_lower
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();

    let mut removed = 0usize;
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let lower_bytes: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
        let content_match = contains_subslice(&lower_bytes, full_ascii)
            || contains_subslice(&lower_bytes, &full_utf16);
        if content_match && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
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
