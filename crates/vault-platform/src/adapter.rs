use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use vault_core::format::VAULT_EXTENSION;

pub const APP_DIR_NAME: &str = "VaultForge";
pub const DB_FILE_NAME: &str = "vault-db.vdb";

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("platform directory unavailable: {0}")]
    MissingDir(&'static str),

    #[error("operation not supported on this platform: {0}")]
    Unsupported(&'static str),

    #[error("OS API error: {0}")]
    Os(String),
}

pub type PlatformResult<T> = Result<T, PlatformError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformPaths {
    pub config_dir: PathBuf,
    pub db_path: PathBuf,
    pub icons_dir: PathBuf,
}

impl PlatformPaths {
    pub fn from_config_dir(config_dir: PathBuf) -> Self {
        let db_path = config_dir.join(DB_FILE_NAME);
        let icons_dir = config_dir.join("icons");
        Self {
            config_dir,
            db_path,
            icons_dir,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IntegrationConfig {
    pub exe_path: PathBuf,
    pub icon_path: Option<PathBuf>,
    pub extension: String,
}

impl IntegrationConfig {
    pub fn new(exe_path: PathBuf, icon_path: Option<PathBuf>) -> Self {
        Self {
            exe_path,
            icon_path,
            extension: VAULT_EXTENSION.to_owned(),
        }
    }

    pub fn normalized_extension(&self) -> &str {
        self.extension.trim_start_matches('.')
    }
}

pub trait PlatformAdapter {
    fn app_paths(&self) -> PlatformResult<PlatformPaths>;
    fn register_shell_integration(&self, cfg: &IntegrationConfig) -> PlatformResult<()>;
    fn unregister_shell_integration(&self, extension: &str) -> PlatformResult<()>;
    fn set_autostart_agent(&self, agent_exe: &Path, enabled: bool) -> PlatformResult<()>;
    fn idle_duration(&self) -> PlatformResult<Duration>;
    fn notify_shell_changed(&self);
    fn reveal_in_file_manager(&self, path: &Path) -> PlatformResult<()>;
    fn open_url(&self, url: &str) -> PlatformResult<()>;

    fn primary_screen_size(&self) -> Option<(u32, u32)> {
        None
    }

    fn set_hidden_flags(&self, _path: &Path, _hidden: bool, _system: bool) -> PlatformResult<()> {
        Ok(())
    }

    fn get_hidden_flags(&self, _path: &Path) -> Option<(bool, bool)> {
        None
    }

    fn set_access_denied(&self, _path: &Path, _denied: bool) -> PlatformResult<()> {
        Ok(())
    }

    fn available_disk_space(&self, _path: &Path) -> Option<u64> {
        None
    }

    fn pick_file(&self, _title: &str, _vault_only: bool) -> Option<PathBuf> {
        None
    }

    fn pick_files(&self, title: &str, vault_only: bool) -> Vec<PathBuf> {
        self.pick_file(title, vault_only).into_iter().collect()
    }

    fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
        None
    }

    fn supports_ntfs_acl(&self, _path: &Path) -> bool {
        false
    }

    fn set_delete_protected(&self, _path: &Path, _protected: bool) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "delete protection is not supported on this platform",
        ))
    }

    fn set_folder_sealed_lock(&self, _folder: &Path, _locked: bool) -> PlatformResult<()> {
        Ok(())
    }

    fn clear_recent_entries(&self, _target: &Path) -> PlatformResult<usize> {
        Ok(0)
    }
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn is_portable_mode() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let name_is_portable = exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().contains("portable"));
    #[cfg(target_os = "windows")]
    {
        if name_is_portable {
            return true;
        }
        let is_dev_build = exe.components().any(|c| c.as_os_str() == "target");
        if !is_dev_build && let Some(dir) = exe.parent() {
            return !dir.join("unins000.exe").exists();
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        name_is_portable
    }
}

pub fn validate_http_url(url: &str) -> PlatformResult<()> {
    let valid_scheme = url.starts_with("https://") || url.starts_with("http://");
    let has_forbidden = url.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '&' | '|' | '^' | '<' | '>' | '"' | '\'' | ';' | '`')
    });
    if !valid_scheme || has_forbidden {
        return Err(PlatformError::Os(
            "refused to open invalid or unsafe URL".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_extension_and_escapes_xml() {
        let mut cfg = IntegrationConfig::new(PathBuf::from("vaultforge"), None);
        cfg.extension = ".vfg".to_owned();
        assert_eq!(cfg.normalized_extension(), "vfg");
        assert_eq!(
            xml_escape(r#"a&b<"c">'d'"#),
            "a&amp;b&lt;&quot;c&quot;&gt;&apos;d&apos;"
        );
    }

    #[test]
    fn validates_http_urls_strictly() {
        assert!(validate_http_url("https://github.com/NetForgeDev/VaultForge").is_ok());
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("https://example.com/&calc").is_err());
    }
}
