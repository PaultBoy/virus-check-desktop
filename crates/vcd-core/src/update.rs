//! Update checks against GitHub Releases and verified updates.
//!
//! Two channels share the release: an Inno Setup install takes the published
//! setup installer, while a portable copy takes the released
//! `virus-check-desktop.exe` and replaces itself in place. Both assets are
//! checked against the `sha256:` digest the release API reports before they
//! are used; a release without the expected asset or digest is refused.

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::download;

pub const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/PaultBoy/virus-check-desktop/releases/latest";

const INSTALLER_PREFIX: &str = "VirusCheckDesktop-Setup";
const INSTALLER_SUFFIX: &str = ".exe";
const PORTABLE_ASSET_NAME: &str = "virus-check-desktop.exe";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{18509130-FE4F-4061-BAC4-4E29050F799C}_is1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateChannel {
    Installed,
    Portable,
}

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
    pub channel: UpdateChannel,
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

/// An Inno Setup install records its folder in the per-user (or machine)
/// uninstall key and keeps `unins000.exe` next to the app; anything else is a
/// portable copy.
pub fn detect_channel(running_exe: &Path) -> UpdateChannel {
    let Some(dir) = running_exe.parent() else {
        return UpdateChannel::Portable;
    };
    if let Some(installed) = installed_directory()
        && same_directory(&installed, dir)
    {
        return UpdateChannel::Installed;
    }
    if dir.join("unins000.exe").is_file() {
        return UpdateChannel::Installed;
    }
    UpdateChannel::Portable
}

fn installed_directory() -> Option<PathBuf> {
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const ERROR_SUCCESS: i32 = 0;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            name: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    let subkey: Vec<u16> = UNINSTALL_KEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut key: isize = 0;
        if unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
            continue;
        }
        let mut found = None;
        for value_name in ["InstallLocation", "Inno Setup: App Path"] {
            let name: Vec<u16> = value_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut buffer = [0u16; 1024];
            let mut size = (buffer.len() * size_of::<u16>()) as u32;
            let mut kind: u32 = 0;
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    buffer.as_mut_ptr(),
                    &mut size,
                )
            };
            if status == ERROR_SUCCESS && (kind == REG_SZ || kind == REG_EXPAND_SZ) {
                let length = (size as usize / size_of::<u16>()).min(buffer.len());
                let end = buffer[..length]
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(length);
                if end > 0 {
                    found = Some(PathBuf::from(OsString::from_wide(&buffer[..end])));
                    break;
                }
            }
        }
        unsafe { RegCloseKey(key) };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn same_directory(a: &Path, b: &Path) -> bool {
    let normalize = |path: &Path| {
        let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let text = resolved.to_string_lossy().to_lowercase();
        text.trim_end_matches(['\\', '/']).to_string()
    };
    normalize(a) == normalize(b)
}

/// Ask GitHub for the latest release and compare it with `current`, selecting
/// the asset for the channel the app is running from.
pub fn check_for_update(current: &str, channel: UpdateChannel) -> Result<UpdateCheck, String> {
    let dir = download::per_run_directory("vcd-update-check")?;
    let body = dir.join("latest.json");
    let agent = format!("VirusCheckDesktop/{current}");
    let result = download::fetch_as(RELEASES_LATEST_URL, &body, Some(&agent)).and_then(|()| {
        let text = fs::read_to_string(&body)
            .map_err(|error| format!("cannot read the update response: {error}"))?;
        parse_release(current, &text, channel)
    });
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Pure half of [`check_for_update`], testable without the network.
pub fn parse_release(
    current: &str,
    json: &str,
    channel: UpdateChannel,
) -> Result<UpdateCheck, String> {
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

    let asset = select_asset(&release.assets, &latest, channel)?;
    Ok(UpdateCheck::Available(UpdateInfo {
        tag: release.tag_name,
        version: latest,
        channel,
        asset,
    }))
}

/// Download the update asset to the updates folder and verify its digest. An
/// existing file that already matches the digest is reused.
pub fn download_update(asset: &UpdateAsset) -> Result<PathBuf, String> {
    let name = safe_asset_name(&asset.name)?;
    if !asset.url.starts_with("https://") {
        return Err(format!("the update URL is not HTTPS: {}", asset.url));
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
    download::verify_sha256(&destination, &asset.sha256, "update")?;
    Ok(destination)
}

/// Copy the downloaded portable executable next to the running one, verify the
/// copy, then swap it in. Windows lets a running executable be renamed, so the
/// old file moves to `<name>.old` and the verified file takes its place. The
/// caller starts the new executable and closes the old instance; the backup is
/// removed on the next start.
pub fn replace_portable_exe(
    downloaded: &Path,
    running_exe: &Path,
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    let staged = portable_staged_path(running_exe);
    let backup = portable_backup_path(running_exe);
    fs::copy(downloaded, &staged).map_err(|error| {
        format!(
            "cannot copy the update next to {}: {error}",
            running_exe.display()
        )
    })?;
    let verified = download::sha256_file(&staged)
        .ok()
        .is_some_and(|hash| hash.eq_ignore_ascii_case(expected_sha256));
    if !verified {
        let _ = fs::remove_file(&staged);
        return Err("the staged portable update does not match the release SHA-256".to_string());
    }
    let _ = fs::remove_file(&backup);
    if let Err(error) = fs::rename(running_exe, &backup) {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "cannot move {} aside for the update: {error}",
            running_exe.display()
        ));
    }
    if let Err(error) = fs::rename(&staged, running_exe) {
        let _ = fs::rename(&backup, running_exe);
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "cannot place the updated executable at {}: {error}",
            running_exe.display()
        ));
    }
    Ok(running_exe.to_path_buf())
}

/// Put the previous executable back when the new one could not be started.
pub fn rollback_portable_exe(running_exe: &Path) {
    let backup = portable_backup_path(running_exe);
    if !backup.is_file() {
        return;
    }
    let _ = fs::remove_file(running_exe);
    let _ = fs::rename(&backup, running_exe);
}

pub fn portable_backup_path(running_exe: &Path) -> PathBuf {
    sibling_with_suffix(running_exe, ".old")
}

fn portable_staged_path(running_exe: &Path) -> PathBuf {
    sibling_with_suffix(running_exe, ".new")
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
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

fn select_asset(
    assets: &[ReleaseAsset],
    version: &str,
    channel: UpdateChannel,
) -> Result<UpdateAsset, String> {
    let asset = match channel {
        UpdateChannel::Installed => {
            let is_installer = |asset: &ReleaseAsset| {
                asset.name.starts_with(INSTALLER_PREFIX) && asset.name.ends_with(INSTALLER_SUFFIX)
            };
            assets
                .iter()
                .find(|asset| is_installer(asset) && asset.name.contains(version))
                .or_else(|| assets.iter().find(|asset| is_installer(asset)))
                .ok_or_else(|| {
                    format!(
                        "the latest release ({version}) has no installer asset ({INSTALLER_PREFIX}-*.exe)"
                    )
                })?
        }
        UpdateChannel::Portable => assets
            .iter()
            .find(|asset| asset.name == PORTABLE_ASSET_NAME)
            .ok_or_else(|| {
                format!(
                    "the latest release ({version}) has no portable executable ({PORTABLE_ASSET_NAME})"
                )
            })?,
    };
    validate_asset(asset)
}

fn validate_asset(asset: &ReleaseAsset) -> Result<UpdateAsset, String> {
    if !asset.browser_download_url.starts_with("https://") {
        return Err(format!(
            "the update URL is not HTTPS: {}",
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
                "the update {} has no SHA-256 digest in the release",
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
        return Err(format!("invalid update file name '{name}'"));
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
                "name": "virus-check-desktop.exe",
                "browser_download_url": "https://example.test/virus-check-desktop.exe",
                "size": 30,
                "digest": "sha256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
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
    fn an_installed_release_offers_the_installer_asset() {
        let check = parse_release("0.12.0", RELEASE, UpdateChannel::Installed).expect("check");
        let UpdateCheck::Available(info) = check else {
            panic!("expected an available update");
        };
        assert_eq!(info.tag, "v0.12.1");
        assert_eq!(info.version, "0.12.1");
        assert_eq!(info.channel, UpdateChannel::Installed);
        assert_eq!(info.asset.name, "VirusCheckDesktop-Setup-0.12.1.exe");
        assert_eq!(
            info.asset.url,
            "https://example.test/VirusCheckDesktop-Setup-0.12.1.exe"
        );
        assert_eq!(info.asset.size, 20);
        assert_eq!(info.asset.sha256, "b".repeat(64));
    }

    #[test]
    fn a_portable_release_offers_the_portable_executable() {
        let check = parse_release("0.12.0", RELEASE, UpdateChannel::Portable).expect("check");
        let UpdateCheck::Available(info) = check else {
            panic!("expected an available update");
        };
        assert_eq!(info.channel, UpdateChannel::Portable);
        assert_eq!(info.asset.name, "virus-check-desktop.exe");
        assert_eq!(
            info.asset.url,
            "https://example.test/virus-check-desktop.exe"
        );
        assert_eq!(info.asset.size, 30);
        assert_eq!(info.asset.sha256, "c".repeat(64));
    }

    #[test]
    fn the_same_or_an_older_release_is_up_to_date() {
        let same = parse_release("0.12.1", RELEASE, UpdateChannel::Installed).expect("check");
        assert!(matches!(
            same,
            UpdateCheck::UpToDate { current, latest } if current == "0.12.1" && latest == "0.12.1"
        ));
        let older = parse_release("0.13.0", RELEASE, UpdateChannel::Portable).expect("check");
        assert!(matches!(older, UpdateCheck::UpToDate { .. }));
    }

    #[test]
    fn a_release_without_the_channels_asset_or_digest_is_rejected() {
        let no_setup = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "virus-check-desktop.exe",
                "browser_download_url": "https://example.test/app.exe",
                "size": 1
            }]
        }"#;
        let error = parse_release("0.12.0", no_setup, UpdateChannel::Installed).unwrap_err();
        assert!(error.contains("no installer"), "{error}");

        let no_portable = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "VirusCheckDesktop-Setup-0.12.1.exe",
                "browser_download_url": "https://example.test/setup.exe",
                "size": 1,
                "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        }"#;
        let error = parse_release("0.12.0", no_portable, UpdateChannel::Portable).unwrap_err();
        assert!(error.contains("no portable executable"), "{error}");

        let no_digest = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "VirusCheckDesktop-Setup-0.12.1.exe",
                "browser_download_url": "https://example.test/setup.exe",
                "size": 1
            }]
        }"#;
        let error = parse_release("0.12.0", no_digest, UpdateChannel::Installed).unwrap_err();
        assert!(error.contains("SHA-256"), "{error}");

        let plain_http = r#"{
            "tag_name": "v0.12.1",
            "assets": [{
                "name": "virus-check-desktop.exe",
                "browser_download_url": "http://example.test/app.exe",
                "size": 1,
                "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        }"#;
        let error = parse_release("0.12.0", plain_http, UpdateChannel::Portable).unwrap_err();
        assert!(error.contains("HTTPS"), "{error}");
    }

    #[test]
    fn an_update_name_cannot_escape_the_updates_folder() {
        assert!(safe_asset_name("VirusCheckDesktop-Setup-0.12.1.exe").is_ok());
        assert!(safe_asset_name("virus-check-desktop.exe").is_ok());
        assert!(safe_asset_name("..\\evil.exe").is_err());
        assert!(safe_asset_name("folder/setup.exe").is_err());
        assert!(safe_asset_name("C:evil.exe").is_err());
        assert!(safe_asset_name("setup.txt").is_err());
        assert!(safe_asset_name("").is_err());
    }

    #[test]
    fn a_portable_update_swaps_the_executable_and_can_be_rolled_back() {
        let dir = download::per_run_directory("vcd-portable-swap").expect("temp dir");
        let running = dir.join("virus-check-desktop.exe");
        fs::write(&running, b"old-build").expect("write old");
        let downloaded = dir.join("downloaded.exe");
        fs::write(&downloaded, b"new-build").expect("write new");
        let digest = download::sha256_file(&downloaded).expect("hash new");

        let target = replace_portable_exe(&downloaded, &running, &digest).expect("replace");
        assert_eq!(target, running);
        assert_eq!(fs::read(&running).expect("read new"), b"new-build");
        assert_eq!(
            fs::read(portable_backup_path(&running)).expect("read backup"),
            b"old-build"
        );
        assert!(!portable_staged_path(&running).exists());

        rollback_portable_exe(&running);
        assert_eq!(fs::read(&running).expect("read old"), b"old-build");
        assert!(!portable_backup_path(&running).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mismatched_portable_download_leaves_the_running_exe_untouched() {
        let dir = download::per_run_directory("vcd-portable-mismatch").expect("temp dir");
        let running = dir.join("virus-check-desktop.exe");
        fs::write(&running, b"old-build").expect("write old");
        let downloaded = dir.join("downloaded.exe");
        fs::write(&downloaded, b"new-build").expect("write new");

        let error = replace_portable_exe(&downloaded, &running, &"0".repeat(64)).unwrap_err();
        assert!(error.contains("SHA-256"), "{error}");
        assert_eq!(fs::read(&running).expect("read old"), b"old-build");
        assert!(!portable_staged_path(&running).exists());
        assert!(!portable_backup_path(&running).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn directories_compare_case_insensitively() {
        let dir = download::per_run_directory("vcd-same-dir").expect("temp dir");
        assert!(same_directory(&dir, &dir));
        let other = dir.join("child");
        fs::create_dir(&other).expect("child dir");
        assert!(!same_directory(&dir, &other));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_uninstaller_marker_selects_the_installed_channel() {
        let dir = download::per_run_directory("vcd-channel").expect("temp dir");
        let exe = dir.join("virus-check-desktop.exe");
        fs::write(&exe, b"app").expect("write app");
        assert_eq!(detect_channel(&exe), UpdateChannel::Portable);
        fs::write(dir.join("unins000.exe"), b"uninstaller").expect("write uninstaller");
        assert_eq!(detect_channel(&exe), UpdateChannel::Installed);
        let _ = fs::remove_dir_all(&dir);
    }
}
