use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/NetForgeDev/VaultForge/releases/latest";
const RELEASES_LIST_API: &str =
    "https://api.github.com/repos/NetForgeDev/VaultForge/releases?per_page=15";
const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
const MAX_DOWNLOAD_BYTES: u64 = 150 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 1024 * 1024;
const USER_AGENT: &str = concat!("VaultForge/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub is_prerelease: bool,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub checksums_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    UpToDate(String),
    Available(ReleaseInfo),
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

pub fn check_latest_release(
    current_version: &str,
    include_prereleases: bool,
) -> Result<UpdateCheck, String> {
    let current = parse_version(current_version)?;
    // Always follow pre-releases while running a pre-release build so testers receive
    // newer RC builds and the final stable release automatically.
    let want_pre = include_prereleases || !current.pre.is_empty();
    let agent = http_agent()?;

    let (latest, release) = if want_pre {
        let body = agent
            .get(RELEASES_LIST_API)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("Update check failed: {e}"))?
            .body_mut()
            .with_config()
            .limit(MAX_CHECKSUMS_BYTES)
            .read_to_string()
            .map_err(|e| format!("Failed to read release list: {e}"))?;
        let releases: Vec<GithubRelease> =
            serde_json::from_str(&body).map_err(|e| format!("Invalid releases JSON: {e}"))?;
        pick_best_release(releases, true)
            .ok_or_else(|| "No published releases found.".to_owned())?
    } else {
        let body = agent
            .get(LATEST_RELEASE_API)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("Update check failed: {e}"))?
            .body_mut()
            .with_config()
            .limit(MAX_CHECKSUMS_BYTES)
            .read_to_string()
            .map_err(|e| format!("Failed to read release metadata: {e}"))?;
        let release: GithubRelease =
            serde_json::from_str(&body).map_err(|e| format!("Invalid release JSON: {e}"))?;
        if release.draft || release.prerelease {
            return Ok(UpdateCheck::UpToDate(current.to_string()));
        }
        let ver = parse_version(&release.tag_name)?;
        (ver, release)
    };

    if latest <= current {
        return Ok(UpdateCheck::UpToDate(current.to_string()));
    }

    let version_str = latest.to_string();
    let wanted = current_asset_name(&version_str);
    let fallback = cfg!(target_os = "windows").then(|| {
        format!(
            "VaultForge-{version_str}-windows-{}-portable.exe",
            std::env::consts::ARCH
        )
    });
    let matched = release
        .assets
        .iter()
        .find(|a| a.name == wanted)
        .or_else(|| {
            fallback
                .as_deref()
                .and_then(|fb| release.assets.iter().find(|a| a.name == fb))
        });
    let checksums = release
        .assets
        .iter()
        .find(|a| a.name == CHECKSUMS_ASSET_NAME);

    Ok(UpdateCheck::Available(ReleaseInfo {
        version: version_str,
        is_prerelease: release.prerelease || !latest.pre.is_empty(),
        html_url: release.html_url,
        asset_name: matched.map(|a| a.name.clone()),
        asset_url: matched.map(|a| a.browser_download_url.clone()),
        checksums_url: checksums.map(|a| a.browser_download_url.clone()),
    }))
}

fn pick_best_release(
    releases: Vec<GithubRelease>,
    allow_prereleases: bool,
) -> Option<(Version, GithubRelease)> {
    releases
        .into_iter()
        .filter(|r| !r.draft && (allow_prereleases || !r.prerelease))
        .filter_map(|r| parse_version(&r.tag_name).ok().map(|v| (v, r)))
        .max_by(|(a, _), (b, _)| a.cmp(b))
}

pub fn download_and_verify(info: &ReleaseInfo, dest_dir: &Path) -> Result<PathBuf, String> {
    let asset_name = info
        .asset_name
        .as_deref()
        .ok_or_else(|| "No release package matches this OS/architecture.".to_owned())?;
    let asset_url = info
        .asset_url
        .as_deref()
        .ok_or_else(|| "Release package download URL is missing.".to_owned())?;
    let checksums_url = info.checksums_url.as_deref().ok_or_else(|| {
        "Release is missing SHA256SUMS.txt; refusing unverified download.".to_owned()
    })?;

    ensure_https(asset_url)?;
    ensure_https(checksums_url)?;

    let agent = http_agent()?;
    let sums_text = agent
        .get(checksums_url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Failed to download checksums: {e}"))?
        .body_mut()
        .with_config()
        .limit(MAX_CHECKSUMS_BYTES)
        .read_to_string()
        .map_err(|e| format!("Failed to read checksums: {e}"))?;

    let expected_hash = parse_sha256sums(&sums_text, asset_name).ok_or_else(|| {
        format!("Checksum entry for {asset_name} not found in {CHECKSUMS_ASSET_NAME}.")
    })?;

    let bytes = agent
        .get(asset_url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Failed to download update: {e}"))?
        .body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD_BYTES)
        .read_to_vec()
        .map_err(|e| format!("Failed to read update payload: {e}"))?;

    let actual_hash = sha256_hex(&bytes);
    if !actual_hash.eq_ignore_ascii_case(&expected_hash) {
        return Err("SHA-256 verification failed! Downloaded file was discarded.".to_owned());
    }

    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let dest = dest_dir.join(asset_name);
    let mut file = File::create(&dest).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(dest)
}

pub fn current_asset_name(version: &str) -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match os {
        "windows" if vault_platform::adapter::is_portable_mode() => {
            format!("VaultForge-{version}-windows-{arch}-portable.exe")
        }
        "windows" => format!("VaultForge-{version}-windows-{arch}-setup.exe"),
        "macos" => format!("VaultForge-{version}-macos-{arch}.dmg"),
        _ => format!("VaultForge-{version}-linux-{arch}.tar.gz"),
    }
}

fn http_agent() -> Result<ureq::Agent, String> {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(5)
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    Ok(config.into())
}

fn parse_version(raw: &str) -> Result<Version, String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    Version::parse(trimmed).map_err(|e| format!("Invalid version '{raw}': {e}"))
}

fn ensure_https(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Refusing non-HTTPS update URL.".to_owned())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("Refusing update URL with embedded credentials.".to_owned());
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let trusted = matches!(
        host.as_str(),
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    );
    if !trusted {
        return Err(format!("Refusing update URL from untrusted host: {host}"));
    }
    Ok(())
}

fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    vault_core::crypto::hex_encode(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions_and_checksums() -> Result<(), String> {
        assert!(parse_version("v0.2.0")? > parse_version("0.1.0")?);
        assert_eq!(parse_version("V1.2.3")?, parse_version("1.2.3")?);

        let sums = format!(
            "{} *VaultForge-windows-x86_64.zip\n{}  other.tar.gz\n",
            sha256_hex(b"payload"),
            "0".repeat(64)
        );
        assert_eq!(
            parse_sha256sums(&sums, "VaultForge-windows-x86_64.zip"),
            Some(sha256_hex(b"payload"))
        );
        assert_eq!(parse_sha256sums(&sums, "missing.zip"), None);
        assert!(ensure_https("https://github.com/NetForgeDev/VaultForge").is_ok());
        assert!(ensure_https("http://example.com/file.zip").is_err());
        assert!(ensure_https("https://evil.example.com/VaultForge.exe").is_err());
        assert!(ensure_https("https://github.com@evil.example.com/a").is_err());
        Ok(())
    }

    #[test]
    fn picks_prerelease_only_when_allowed_and_orders_semver_correctly() -> Result<(), String> {
        let make = |tag: &str, prerelease: bool, draft: bool| GithubRelease {
            tag_name: tag.to_owned(),
            html_url: format!("https://github.com/NetForgeDev/VaultForge/releases/tag/{tag}"),
            prerelease,
            draft,
            assets: Vec::new(),
        };
        let list = vec![
            make("v1.9.6", false, false),
            make("v1.9.7-rc.1", true, false),
            make("v1.9.7-rc.2", true, false),
            make("v2.0.0", false, true),
        ];

        let (stable_ver, _) =
            pick_best_release(list, false).ok_or_else(|| "missing stable".to_owned())?;
        assert_eq!(stable_ver, parse_version("1.9.6")?);

        let list_pre = vec![
            make("v1.9.6", false, false),
            make("v1.9.7-rc.1", true, false),
            make("v1.9.7-rc.2", true, false),
            make("v2.0.0", false, true),
        ];
        let (pre_ver, pre_rel) =
            pick_best_release(list_pre, true).ok_or_else(|| "missing pre".to_owned())?;
        assert_eq!(pre_ver, parse_version("1.9.7-rc.2")?);
        assert!(pre_rel.prerelease);
        assert!(parse_version("1.9.7")? > pre_ver);
        Ok(())
    }
}
