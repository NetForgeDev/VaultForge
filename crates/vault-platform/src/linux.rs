use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::adapter::{
    IntegrationConfig, PlatformAdapter, PlatformError, PlatformPaths, PlatformResult,
    validate_http_url, xml_escape,
};

const DESKTOP_ID: &str = "vaultforge.desktop";
const MIME_XML_ID: &str = "vaultforge.xml";
const MIME_TYPE: &str = "application/x-vaultforge";
const AUTOSTART_ID: &str = "vaultforge-agent.desktop";

pub struct LinuxAdapter;

impl PlatformAdapter for LinuxAdapter {
    fn app_paths(&self) -> PlatformResult<PlatformPaths> {
        let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            PathBuf::from(xdg)
        } else {
            let home = std::env::var_os("HOME").ok_or(PlatformError::MissingDir("HOME"))?;
            PathBuf::from(home).join(".config")
        };
        Ok(PlatformPaths::from_config_dir(base.join("vaultforge")))
    }

    fn register_shell_integration(&self, cfg: &IntegrationConfig) -> PlatformResult<()> {
        let data_home = xdg_data_home()?;
        let ext = cfg.normalized_extension();
        let exe = escape_desktop_exec(&cfg.exe_path.display().to_string());
        let icon = cfg
            .icon_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "vaultforge".to_owned());

        let apps_dir = data_home.join("applications");
        fs::create_dir_all(&apps_dir)?;
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=VaultForge\nExec=\"{exe}\" --unlock %f\nIcon={icon}\nMimeType={MIME_TYPE};\nTerminal=false\nCategories=Utility;Security;\n"
        );
        fs::write(apps_dir.join(DESKTOP_ID), desktop)?;

        let mime_dir = data_home.join("mime/packages");
        fs::create_dir_all(&mime_dir)?;
        let mime_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n  <mime-type type=\"{MIME_TYPE}\">\n    <comment>VaultForge Locked Container</comment>\n    <glob pattern=\"*.{}\"/>\n  </mime-type>\n</mime-info>\n",
            xml_escape(ext)
        );
        fs::write(mime_dir.join(MIME_XML_ID), mime_xml)?;

        // KDE Dolphin context menu integration.
        let kio_dir = data_home.join("kio/servicemenus");
        fs::create_dir_all(&kio_dir)?;
        let service_menu = format!(
            "[Desktop Entry]\nType=Service\nMimeType=all/allfiles;inode/directory;\nActions=VaultForgeContext;\n\n[Desktop Action VaultForgeContext]\nName=[Lock/Unlock] VaultForge\nIcon={icon}\nExec=\"{exe}\" --context %F\n"
        );
        fs::write(kio_dir.join(DESKTOP_ID), service_menu)?;

        self.notify_shell_changed();
        Ok(())
    }

    fn unregister_shell_integration(&self, _extension: &str) -> PlatformResult<()> {
        let data_home = xdg_data_home()?;
        remove_if_exists(&data_home.join("applications").join(DESKTOP_ID))?;
        remove_if_exists(&data_home.join("mime/packages").join(MIME_XML_ID))?;
        remove_if_exists(&data_home.join("kio/servicemenus").join(DESKTOP_ID))?;
        self.notify_shell_changed();
        Ok(())
    }

    fn set_autostart_agent(&self, agent_exe: &Path, enabled: bool) -> PlatformResult<()> {
        let dir = self
            .app_paths()?
            .config_dir
            .parent()
            .map(|p| p.join("autostart"));
        let autostart_dir = dir.ok_or(PlatformError::MissingDir("XDG_CONFIG_HOME"))?;
        let file = autostart_dir.join(AUTOSTART_ID);
        if enabled {
            fs::create_dir_all(&autostart_dir)?;
            let content = format!(
                "[Desktop Entry]\nType=Application\nName=VaultForge Agent\nExec=\"{}\" --agent\nTerminal=false\nNoDisplay=true\n",
                escape_desktop_exec(&agent_exe.display().to_string())
            );
            fs::write(file, content)?;
        } else {
            remove_if_exists(&file)?;
        }
        Ok(())
    }

    fn idle_duration(&self) -> PlatformResult<Duration> {
        let output = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.ScreenSaver",
                "--object-path",
                "/org/freedesktop/ScreenSaver",
                "--method",
                "org.freedesktop.ScreenSaver.GetSessionIdleTime",
            ])
            .output()
            .map_err(|_| PlatformError::Unsupported("gdbus idle query unavailable"))?;
        if !output.status.success() {
            return Err(PlatformError::Unsupported(
                "ScreenSaver D-Bus service unavailable",
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let ms = parse_gdbus_idle_ms(&stdout)
            .ok_or_else(|| PlatformError::Os("failed to parse ScreenSaver idle time".to_owned()))?;
        Ok(Duration::from_millis(ms))
    }

    fn notify_shell_changed(&self) {
        if let Ok(data_home) = xdg_data_home() {
            let _ = Command::new("update-mime-database")
                .arg(data_home.join("mime"))
                .status();
            let _ = Command::new("update-desktop-database")
                .arg(data_home.join("applications"))
                .status();
        }
    }

    fn reveal_in_file_manager(&self, path: &Path) -> PlatformResult<()> {
        let target = path.parent().unwrap_or(path);
        Command::new("xdg-open").arg(target).spawn()?;
        Ok(())
    }

    fn open_url(&self, url: &str) -> PlatformResult<()> {
        validate_http_url(url)?;
        Command::new("xdg-open").arg(url).spawn()?;
        Ok(())
    }

    fn clear_recent_entries(&self, target: &Path) -> PlatformResult<usize> {
        let Ok(data_home) = xdg_data_home() else {
            return Ok(0);
        };
        let xbel_path = data_home.join("recently-used.xbel");
        let Ok(content) = fs::read_to_string(&xbel_path) else {
            return Ok(0);
        };
        let (filtered, removed) = strip_xbel_bookmarks(&content, target);
        if removed > 0 {
            let tmp = xbel_path.with_extension("xbel.vf-tmp");
            fs::write(&tmp, filtered)?;
            fs::rename(&tmp, &xbel_path)?;
        }
        Ok(removed)
    }

    fn available_disk_space(&self, path: &Path) -> Option<u64> {
        let probe = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        let output = Command::new("df").args(["-PB1"]).arg(probe).output().ok()?;
        if !output.status.success() {
            return None;
        }
        parse_df_avail_bytes(&String::from_utf8_lossy(&output.stdout))
    }

    fn pick_file(&self, title: &str, vault_only: bool) -> Option<PathBuf> {
        let mut zenity = Command::new("zenity");
        zenity.args(["--file-selection", "--title", title]);
        if vault_only {
            zenity.args(["--file-filter", "VaultForge Containers (*.vfg) | *.vfg"]);
        }
        if let Some(p) = run_picker(zenity) {
            return Some(p);
        }
        let mut kdialog = Command::new("kdialog");
        kdialog.args(["--title", title, "--getopenfilename", "."]);
        if vault_only {
            kdialog.arg("*.vfg | VaultForge Containers");
        }
        run_picker(kdialog)
    }

    fn pick_files(&self, title: &str, vault_only: bool) -> Vec<PathBuf> {
        let mut zenity = Command::new("zenity");
        zenity.args([
            "--file-selection",
            "--multiple",
            "--separator=\n",
            "--title",
            title,
        ]);
        if vault_only {
            zenity.args(["--file-filter", "VaultForge Containers (*.vfg) | *.vfg"]);
        }
        if let Some(paths) = run_picker_multi(zenity) {
            return paths;
        }
        let mut kdialog = Command::new("kdialog");
        kdialog.args([
            "--title",
            title,
            "--multiple",
            "--separate-output",
            "\n",
            "--getopenfilename",
            ".",
        ]);
        if vault_only {
            kdialog.arg("*.vfg | VaultForge Containers");
        }
        run_picker_multi(kdialog).unwrap_or_default()
    }

    fn pick_folder(&self, title: &str) -> Option<PathBuf> {
        let mut zenity = Command::new("zenity");
        zenity.args(["--file-selection", "--directory", "--title", title]);
        if let Some(p) = run_picker(zenity) {
            return Some(p);
        }
        let mut kdialog = Command::new("kdialog");
        kdialog.args(["--title", title, "--getexistingdirectory", "."]);
        run_picker(kdialog)
    }
}

fn run_picker(mut cmd: Command) -> Option<PathBuf> {
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let path_str = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!path_str.is_empty()).then(|| PathBuf::from(path_str))
}

fn run_picker_multi(mut cmd: Command) -> Option<Vec<PathBuf>> {
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let paths: Vec<PathBuf> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    (!paths.is_empty()).then_some(paths)
}

fn parse_df_avail_bytes(stdout: &str) -> Option<u64> {
    let line = stdout.lines().nth(1)?;
    line.split_whitespace().nth(3)?.parse::<u64>().ok()
}

fn parse_gdbus_idle_ms(stdout: &str) -> Option<u64> {
    let inner = stdout
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(stdout.trim());
    // Take only the value token so type prefixes like `uint32` do not pollute the digits.
    let first_field = inner.split(',').next()?.trim();
    first_field.split_whitespace().last()?.parse::<u64>().ok()
}

fn escape_desktop_exec(path: &str) -> String {
    path.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
}

fn percent_encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn strip_xbel_bookmarks(xml: &str, target: &Path) -> (String, usize) {
    let target_str = target.to_string_lossy();
    let file_uri = format!("file://{}", percent_encode_uri_path(&target_str));
    let exact_href = format!("href=\"{file_uri}\"");
    let exact_href_xml = format!("href=\"{}\"", xml_escape(&file_uri));
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut removed = 0usize;

    while let Some(start) = rest.find("<bookmark ") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find("</bookmark>") else {
            out.push_str(after_start);
            return (out, removed);
        };
        let end = end_rel + "</bookmark>".len();
        let block = &after_start[..end];
        let open_tag = block.split('>').next().unwrap_or("");
        if open_tag.contains(&exact_href) || open_tag.contains(&exact_href_xml) {
            removed += 1;
        } else {
            out.push_str(block);
        }
        rest = &after_start[end..];
    }
    out.push_str(rest);
    (out, removed)
}

fn xdg_data_home() -> PlatformResult<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME").ok_or(PlatformError::MissingDir("HOME"))?;
    Ok(PathBuf::from(home).join(".local/share"))
}

fn remove_if_exists(path: &Path) -> PlatformResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gdbus_idle_without_type_prefix_digits() {
        assert_eq!(parse_gdbus_idle_ms("(uint32 12345,)\n"), Some(12345));
        assert_eq!(parse_gdbus_idle_ms("(uint64 0,)"), Some(0));
        assert_eq!(parse_gdbus_idle_ms("(4200,)"), Some(4200));
        assert_eq!(parse_gdbus_idle_ms("invalid"), None);
    }

    #[test]
    fn strip_xbel_matches_exact_href_only() {
        let xml = concat!(
            "<xbel>",
            "<bookmark href=\"file:///home/u/doc\"></bookmark>",
            "<bookmark href=\"file:///home/u/documents/a.txt\"></bookmark>",
            "<bookmark href=\"file:///home/u/my%20doc.pdf\"></bookmark>",
            "</xbel>"
        );
        let (out, removed) = strip_xbel_bookmarks(xml, Path::new("/home/u/doc"));
        assert_eq!(removed, 1);
        assert!(!out.contains("file:///home/u/doc\""));
        assert!(out.contains("documents/a.txt"));

        let (out2, removed2) = strip_xbel_bookmarks(&out, Path::new("/home/u/my doc.pdf"));
        assert_eq!(removed2, 1);
        assert!(!out2.contains("my%20doc.pdf"));
        assert!(out2.contains("documents/a.txt"));
    }
}
