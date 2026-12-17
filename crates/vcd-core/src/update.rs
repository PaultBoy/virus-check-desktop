//! Update checks against GitHub Releases and verified installer downloads.
//!
//! The release JSON is fetched through the same bounded download helpers as
//! ClamAV and Sandboxie. The installer is saved under the user's local app data
//! and checked against the `sha256:` digest the release API reports before the
//! UI offers to run it; a release without an installer or digest is refused.

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

use crate::download;

pub const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/PaultBoy/virus-check-desktop/releases/latest";

const INSTALLER_PREFIX: &str = "VirusCheckDesktop-Setup";
const INSTALLER_SUFFIX: &str = ".exe";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    pub tag: String,
    pub version: String,
    pub asset: UpdateAsset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    UpToDate { current: String, latest: String },
    Available(UpdateInfo),
}

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

/// Ask GitHub for the latest release and compare it with `current`.
pub fn check_for_update(current: &str) -> Result<UpdateCheck, String> {
    let dir = download::per_run_directory("vcd-update-check")?;
    let body = dir.join("latest.json");
    let agent = format!("VirusCheckDesktop/{current}");
    let result = download::fetch_as(RELEASES_LATEST_URL, &body, Some(&agent)).and_then(|()| {
        let text = fs::read_to_string(&body)
            .map_err(|error| format!("cannot read the update response: {error}"))?;
        parse_release(current, &text)
    });
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Pure half of [`check_for_update`], testable without the network.
pub fn parse_release(current: &str, json: &str) -> Result<UpdateCheck, String> {
    let current_number = parse_version(current)?;
    let release: Release = serde_json::from_str(json)
        .map_err(|error| format!("cannot read the latest release response: {error}"))?;
    let latest_number = parse_version(&release.tag_name)?;
    let latest = normalized_version(&release.tag_name);
    if latest_number <= current_number {
        return Ok(UpdateCheck::UpToDate {
            current: normalized_version(current),
            latest,
        });
    }

    let asset = select_installer_asset(&release.assets, &latest)?;
    Ok(UpdateCheck::Available(UpdateInfo {
        tag: release.tag_name,
        version: latest,
        asset,
    }))
}

/// Download the installer to the updates folder and verify its digest. An
/// existing file that already matches the digest is reused.
pub fn download_installer(asset: &UpdateAsset) -> Result<PathBuf, String> {
    let name = safe_asset_name(&asset.name)?;
    if !asset.url.starts_with("https://") {
        return Err(format!("the installer URL is not HTTPS: {}", asset.url));
    }
    let dir = updates_directory()?;
    let destination = dir.join(name);
    if destination.is_file()
        && download::sha256_file(&destination)
            .is_ok_and(|hash| hash.eq_ignore_ascii_case(&asset.sha256))
    {
        return Ok(destination);
    }

    let agent = format!("VirusCheckDesktop/{}", env!("CARGO_PKG_VERSION"));
    download::fetch_as(&asset.url, &destination, Some(&agent))?;
    download::verify_sha256(&destination, &asset.sha256, "update installer")?;
    Ok(destination)
}

fn updates_directory() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("VirusCheckDesktop").join("updates");
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    Ok(dir)
}

fn parse_version(text: &str) -> Result<(u64, u64, u64), String> {
    let normalized = normalized_version(text);
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("unrecognized version '{text}'"));
    }
    let mut numbers = [0_u64; 3];
    for (slot, part) in numbers.iter_mut().zip(parts) {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("unrecognized version '{text}'"));
        }
        *slot = part
            .parse::<u64>()
            .map_err(|_| format!("unrecognized version '{text}'"))?;
    }
    Ok((numbers[0], numbers[1], numbers[2]))
}

fn normalized_version(text: &str) -> String {
    let trimmed = text.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .to_string()
}

fn select_installer_asset(assets: &[ReleaseAsset], version: &str) -> Result<UpdateAsset, String> {
    let is_installer = |asset: &ReleaseAsset| {
        asset.name.starts_with(INSTALLER_PREFIX) && asset.name.ends_with(INSTALLER_SUFFIX)
    };
    let asset = assets
        .iter()
        .find(|asset| is_installer(asset) && asset.name.contains(version))
        .or_else(|| assets.iter().find(|asset| is_installer(asset)))
        .ok_or_else(|| {
            format!(
                "the latest release ({version}) has no installer asset ({INSTALLER_PREFIX}-*.exe)"
            )
        })?;
    if !asset.browser_download_url.starts_with("https://") {
        return Err(format!(
            "the installer URL is not HTTPS: {}",
            asset.browser_download_url
        ));
    }
    let digest = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| {
            format!(
                "the installer {} has no SHA-256 digest in the release",
                asset.name
            )
        })?;

    Ok(UpdateAsset {
        name: asset.name.clone(),
        url: asset.browser_download_url.clone(),
        size: asset.size,
        sha256: digest.to_ascii_lowercase(),
    })
}

fn safe_asset_name(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || !name.ends_with(INSTALLER_SUFFIX)
    {
        return Err(format!("invalid installer file name '{name}'"));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: &str = r#"{
        "tag_name": "v0.12.1",
        "assets": [
            {
                "name": "vcd.exe",
                "browser_download_url": "https://example.test/vcd.exe",
                "size": 10,
                "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            {
                "name": "VirusCheckDesktop-Setup-0.12.1.exe",
                "browser_download_url": "https://example.test/VirusCheckDesktop-Setup-0.12.1.exe",
                "size": 20,
                "digest": "sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
            }
        ]
    }"#;

    #[test]
    fn versions_compare_numerically() {
        assert!(parse_version("v0.12.0").unwrap() > parse_version("0.11.19").unwrap());
        assert_eq!(parse_version("v1.2.3").unwrap(), (1, 2, 3));
        assert_eq!(normalized_version(" v0.12.0 "), "0.12.0");
        assert!(parse_version("nope").is_err());
        assert!(parse_version("1.2").is_err());
        assert!(parse_version("1.2.x").is_err());
    }

    #[test]
    fn a_newer_release_offers_the_installer_asset() {
        let check = parse_release("0.12.0", RELEASE).expect("check");
        let UpdateCheck::Available(info) = check else {
            panic!("expected an available update");
        };
        assert_eq!(info.tag, "v0.12.1");
        assert_eq!(info.version, "0.12.1");
        assert_eq!(info.asset.name, "VirusCheckDesktop-Setup-0.12.1.exe");
        assert_eq!(
            info.asset.url,
            "https://example.test/VirusCheckDesktop-Setup-0.12.1.exe"
        );
        assert_eq!(info.asset.size, 20);
        assert_eq!(info.asset.sha256, "b".repeat(64));
    }

    #[test]
    fn the_same_or_an_older_release_is_up_to_date() {
        let same = parse_release("0.12.1", RELEASE).expect("check");
        assert!(matches!(
            same,
            UpdateCheck::UpToDate { current, latest } if current == "0.12.1" && latest == "0.12.1"
        ));
        let older = parse_release("0.13.0", RELEASE).expect("check");
        assert!(matches!(older, UpdateCheck::UpToDate { .. }));
    }

    #[test]
    fn a_release_without_installer_or_digest_is_rejected() {
        let no_setup = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "virus-check-desktop.exe",
                "browser_download_url": "https://example.test/app.exe",
                "size": 1
            }]
        }"#;
        let error = parse_release("0.12.0", no_setup).unwrap_err();
        assert!(error.contains("no installer"), "{error}");

        let no_digest = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "VirusCheckDesktop-Setup-0.12.1.exe",
                "browser_download_url": "https://example.test/setup.exe",
                "size": 1
            }]
        }"#;
        let error = parse_release("0.12.0", no_digest).unwrap_err();
        assert!(error.contains("SHA-256"), "{error}");

        let plain_http = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "VirusCheckDesktop-Setup-0.12.1.exe",
                "browser_download_url": "http://example.test/setup.exe",
                "size": 1,
                "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        }"#;
        let error = parse_release("0.12.0", plain_http).unwrap_err();
        assert!(error.contains("HTTPS"), "{error}");
    }

    #[test]
    fn an_installer_name_cannot_escape_the_updates_folder() {
        assert!(safe_asset_name("VirusCheckDesktop-Setup-0.12.1.exe").is_ok());
        assert!(safe_asset_name("..\\evil.exe").is_err());
        assert!(safe_asset_name("folder/setup.exe").is_err());
        assert!(safe_asset_name("C:evil.exe").is_err());
        assert!(safe_asset_name("setup.txt").is_err());
        assert!(safe_asset_name("").is_err());
    }
}
