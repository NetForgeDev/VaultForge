use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::CREATE_NO_WINDOW;
use crate::adapter::{PlatformError, PlatformResult};

#[allow(unsafe_code)]
pub(super) fn query_idle_duration() -> PlatformResult<Duration> {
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
pub(super) fn query_primary_screen_size() -> Option<(u32, u32)> {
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
pub(super) fn apply_hidden_flags(path: &Path, hidden: bool, system: bool) -> PlatformResult<()> {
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
pub(super) fn query_hidden_flags(path: &Path) -> Option<(bool, bool)> {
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

#[allow(unsafe_code)]
pub(super) fn set_readonly_flag(path: &Path, readonly: bool) -> PlatformResult<()> {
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
pub(super) fn query_available_disk_space(path: &Path) -> Option<u64> {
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

pub(super) fn pick_file_dialog(title: &str, vault_only: bool) -> Option<PathBuf> {
    let filter = if vault_only {
        "VaultForge Containers (*.vfg)|*.vfg|All files (*.*)|*.*"
    } else {
        "All files (*.*)|*.*|VaultForge Containers (*.vfg)|*.vfg"
    };
    let safe_title = title.replace('\'', "");
    // Use an invisible TopMost owner form so dialogs open reliably above the frameless Dashboard.
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form -Property @{{TopMost=$true}}; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '{safe_title}'; $d.Filter = '{filter}'; if ($d.ShowDialog($f) -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }}; $f.Dispose()"
    );
    run_hidden_ps(&script)
}

pub(super) fn pick_folder_dialog(title: &str) -> Option<PathBuf> {
    let safe_title = title.replace('\'', "");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form -Property @{{TopMost=$true}}; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '{safe_title}'; if ($d.ShowDialog($f) -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.SelectedPath) }}; $f.Dispose()"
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

pub(super) fn remove_windows_recent_links(target: &Path) -> usize {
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
        let content_match = contains_path_match(&lower_bytes, full_ascii, false)
            || contains_path_match(&lower_bytes, &full_utf16, true);
        if content_match && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn is_path_end_byte(b: u8) -> bool {
    b == 0
        || b < 0x20
        || matches!(
            b,
            b'\\' | b'/' | b'"' | b'\'' | b':' | b'?' | b'*' | b'<' | b'>' | b'|'
        )
}

fn contains_path_match(haystack: &[u8], needle: &[u8], is_utf16: bool) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let end_limit = haystack.len() - needle.len();
    for i in 0..=end_limit {
        if &haystack[i..i + needle.len()] != needle {
            continue;
        }
        let after = i + needle.len();
        let ok = if after >= haystack.len() {
            true
        } else if is_utf16 {
            after + 1 < haystack.len()
                && haystack[after + 1] == 0
                && is_path_end_byte(haystack[after])
        } else {
            is_path_end_byte(haystack[after])
        };
        if ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_path_match_respects_boundaries() {
        let needle = b"c:\\docs\\report";
        assert!(contains_path_match(b"c:\\docs\\report\0", needle, false));
        assert!(contains_path_match(
            b"c:\\docs\\report\\notes.docx\0",
            needle,
            false
        ));
        assert!(!contains_path_match(
            b"c:\\docs\\report_2026.pdf\0",
            needle,
            false
        ));
        assert!(!contains_path_match(
            b"c:\\docs\\report.txt\0",
            needle,
            false
        ));

        let needle_u16: Vec<u8> = "c:\\docs\\report"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut exact_u16 = needle_u16.clone();
        exact_u16.extend_from_slice(&[0, 0]);
        let mut sibling_u16 = needle_u16.clone();
        sibling_u16.extend_from_slice(&[b'_', 0, b'2', 0, 0, 0]);
        assert!(contains_path_match(&exact_u16, &needle_u16, true));
        assert!(!contains_path_match(&sibling_u16, &needle_u16, true));
    }
}
