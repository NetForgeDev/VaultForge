use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::adapter::{
    APP_DIR_NAME, IntegrationConfig, PlatformAdapter, PlatformError, PlatformPaths, PlatformResult,
    validate_http_url, xml_escape,
};

const LAUNCH_AGENT_LABEL: &str = "dev.netforge.vaultforge.agent";

pub struct MacosAdapter;

impl PlatformAdapter for MacosAdapter {
    fn app_paths(&self) -> PlatformResult<PlatformPaths> {
        let home = std::env::var_os("HOME").ok_or(PlatformError::MissingDir("HOME"))?;
        let config_dir = PathBuf::from(home)
            .join("Library/Application Support")
            .join(APP_DIR_NAME);
        Ok(PlatformPaths::from_config_dir(config_dir))
    }

    fn register_shell_integration(&self, _cfg: &IntegrationConfig) -> PlatformResult<()> {
        // File associations and Finder Quick Actions are registered via the signed .app bundle Info.plist.
        Err(PlatformError::Unsupported(
            "macOS integration is provided by the .app bundle Info.plist",
        ))
    }

    fn unregister_shell_integration(&self, _extension: &str) -> PlatformResult<()> {
        Ok(())
    }

    fn set_autostart_agent(&self, agent_exe: &Path, enabled: bool) -> PlatformResult<()> {
        let home = std::env::var_os("HOME").ok_or(PlatformError::MissingDir("HOME"))?;
        let agents_dir = PathBuf::from(home).join("Library/LaunchAgents");
        let plist_path = agents_dir.join(format!("{LAUNCH_AGENT_LABEL}.plist"));
        if enabled {
            fs::create_dir_all(&agents_dir)?;
            let exe = xml_escape(&agent_exe.display().to_string());
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>{LAUNCH_AGENT_LABEL}</string>\n  <key>ProgramArguments</key><array><string>{exe}</string><string>--agent</string></array>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
            );
            fs::write(plist_path, plist)?;
        } else {
            match fs::remove_file(plist_path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(PlatformError::Io(err)),
            }
        }
        Ok(())
    }

    fn idle_duration(&self) -> PlatformResult<Duration> {
        let output = Command::new("ioreg")
            .args(["-c", "IOHIDSystem"])
            .output()
            .map_err(|_| PlatformError::Unsupported("ioreg unavailable"))?;
        if !output.status.success() {
            return Err(PlatformError::Os(
                "ioreg returned non-zero status".to_owned(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Some(pos) = line.find("HIDIdleTime")
                && let Some(eq) = line[pos..].find('=')
            {
                let digits: String = line[pos + eq + 1..]
                    .chars()
                    .filter(char::is_ascii_digit)
                    .collect();
                let nanos: u64 = digits
                    .parse()
                    .map_err(|_| PlatformError::Os("invalid HIDIdleTime value".to_owned()))?;
                return Ok(Duration::from_nanos(nanos));
            }
        }
        Err(PlatformError::Os(
            "HIDIdleTime not found in ioreg output".to_owned(),
        ))
    }

    fn notify_shell_changed(&self) {}

    fn reveal_in_file_manager(&self, path: &Path) -> PlatformResult<()> {
        Command::new("open").arg("-R").arg(path).spawn()?;
        Ok(())
    }

    fn open_url(&self, url: &str) -> PlatformResult<()> {
        validate_http_url(url)?;
        Command::new("open").arg(url).spawn()?;
        Ok(())
    }

    fn set_delete_protected(&self, path: &Path, protected: bool) -> PlatformResult<()> {
        let flag = if protected { "uchg" } else { "nouchg" };
        let status = Command::new("chflags").args([flag]).arg(path).status()?;
        if !status.success() {
            return Err(PlatformError::Os(format!(
                "chflags {flag} failed with status {status}"
            )));
        }
        Ok(())
    }
}
