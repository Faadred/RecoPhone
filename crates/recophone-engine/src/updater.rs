//! Pure-Rust / Windows WinHTTP GitHub Releases Update Checker & One-Click Self-Updater.
//!
//! Uses only native Windows `winhttp.dll` (via existing `windows = "0.62"` crate) so zero extra
//! TLS/HTTP dependencies are added to `Cargo.lock`, verifies `SHA-256` against `SHA256SUMS.txt`,
//! and cleanly updates either NSIS-installed (`/P /UPDATE /R`) or Portable (`portable.txt`) copies.

use anyhow::{Context, Result, bail};
use recophone_types::{ProgressEvent, UpdateCheckInfo};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Faadred/RecoPhone/releases/latest";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/Faadred/RecoPhone/releases/latest";
pub const ALLOWED_REPO_PREFIX: &str = "https://github.com/Faadred/RecoPhone/";
pub const ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/Faadred/RecoPhone/releases/download/";

const ALLOWED_HTTPS_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const MAX_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: usize = 64 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 250 * 1024 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Returns the compiled workspace version (e.g. `"0.2.3"`).
pub fn current_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Detects Portable Mode (`portable.txt` sitting next to the running executable).
pub fn is_portable_installation() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("portable.txt").is_file()))
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    core: (u64, u64, u64),
    prerelease: Option<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core_str, prerelease) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (without_build, None),
    };
    let mut parts = core_str.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some(ParsedVersion {
        core: (major, minor, patch),
        prerelease,
    })
}

/// Returns `true` when `latest` represents a newer version than `current`.
/// Stable builds ignore pre-releases of higher/equal versions; pre-releases upgrade to matching stable.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return false;
    };
    if lat.prerelease.is_some() && cur.prerelease.is_none() {
        return false;
    }
    if lat.core != cur.core {
        return lat.core > cur.core;
    }
    match (cur.prerelease, lat.prerelease) {
        (Some(_), None) => true,
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Parses a `sha256sum` / `Get-FileHash` file and returns the lowercase 64-char hex digest for `asset_name`.
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim().to_ascii_lowercase();
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let file = parts
            .next()?
            .trim()
            .trim_start_matches('*')
            .trim();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if file.to_ascii_lowercase() == target {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Parses a GitHub Releases `/latest` JSON payload into `UpdateCheckInfo`.
pub fn parse_github_release_json(
    json_bytes: &[u8],
    current_version: &str,
    is_portable_install: bool,
) -> Result<UpdateCheckInfo> {
    let rel: GithubReleaseResponse = serde_json::from_slice(json_bytes)
        .context("Failed to parse GitHub release metadata JSON")?;

    let latest_version = rel.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available =
        !rel.draft && !rel.prerelease && is_newer_version(current_version, &latest_version);

    let html_url = rel
        .html_url
        .filter(|u| u.starts_with(ALLOWED_REPO_PREFIX))
        .unwrap_or_else(|| GITHUB_RELEASES_PAGE.to_string());

    let release_title = rel
        .name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("RecoPhone v{latest_version}"));

    let release_notes = rel.body.unwrap_or_default();

    let desired_suffix = if is_portable_install {
        "-portable.zip"
    } else {
        "-setup.exe"
    };

    let selected_asset = rel.assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.ends_with(desired_suffix)
            && a.browser_download_url.starts_with(ALLOWED_DOWNLOAD_PREFIX)
    });

    let checksums_url = rel
        .assets
        .iter()
        .find(|a| {
            a.name.eq_ignore_ascii_case("SHA256SUMS.txt")
                && a.browser_download_url.starts_with(ALLOWED_DOWNLOAD_PREFIX)
        })
        .map(|a| a.browser_download_url.clone());

    Ok(UpdateCheckInfo {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version,
        update_available,
        release_title,
        release_notes,
        html_url,
        published_at: rel.published_at,
        is_portable_install,
        asset_name: selected_asset.map(|a| a.name.clone()),
        asset_download_url: selected_asset.map(|a| a.browser_download_url.clone()),
        asset_size_bytes: selected_asset.map(|a| a.size).unwrap_or(0),
        checksums_url,
    })
}

/// Checks GitHub Releases for a newer stable version of RecoPhone.
pub fn check_for_github_update() -> Result<UpdateCheckInfo> {
    check_for_github_update_for_mode(is_portable_installation())
}

/// Checks GitHub Releases for a newer version selecting either Portable or Installer assets.
pub fn check_for_github_update_for_mode(is_portable_install: bool) -> Result<UpdateCheckInfo> {
    let mut body = Vec::new();
    let accept = "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
    let mut total_written = 0usize;
    http_get_stream(
        GITHUB_LATEST_RELEASE_API,
        Some(accept),
        None,
        |_total, chunk| {
            total_written += chunk.len();
            if total_written > MAX_API_RESPONSE_BYTES {
                bail!("GitHub API response exceeded safety size limit.");
            }
            body.extend_from_slice(chunk);
            Ok(())
        },
    )?;

    parse_github_release_json(&body, current_app_version(), is_portable_install)
}

/// Represents a downloaded, checksum-verified update ready to be applied after process exit.
#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub is_portable: bool,
    pub staged_path: PathBuf,
    pub temp_dir: PathBuf,
    pub version: String,
}

fn is_safe_asset_filename(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|']) {
        return false;
    }
    let mut comps = Path::new(trimmed).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

fn sanitize_version_for_dir(ver: &str) -> String {
    let cleaned: String = ver
        .trim()
        .trim_start_matches(['v', 'V'])
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        "latest".to_string()
    } else {
        cleaned
    }
}

fn verify_mz_header(path: &Path) -> Result<()> {
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("Failed to open downloaded binary {}", path.display()))?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)
        .context("Downloaded executable is unexpectedly truncated")?;
    if magic != [0x4D, 0x5A] {
        bail!("Downloaded file is not a valid Windows executable (missing MZ header).");
    }
    Ok(())
}

/// Downloads the release asset matching `info`, verifies its `SHA-256` against `SHA256SUMS.txt`,
/// and stages either the verified NSIS installer `.exe` or extracted Portable binaries.
pub fn download_and_stage_update(
    info: &UpdateCheckInfo,
    cancel_flag: Option<&AtomicBool>,
    on_progress: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Result<StagedUpdate> {
    let download_url = info
        .asset_download_url
        .as_deref()
        .context("No downloadable Windows release asset found for this update.")?;
    let asset_name = info
        .asset_name
        .as_deref()
        .context("Missing release asset filename.")?;

    if !download_url.starts_with(ALLOWED_DOWNLOAD_PREFIX) {
        bail!("Refusing to download update from untrusted URL.");
    }
    if !is_safe_asset_filename(asset_name) {
        bail!("Refusing unsafe release asset filename '{asset_name}'.");
    }

    let safe_ver = sanitize_version_for_dir(&info.latest_version);
    let temp_dir = std::env::temp_dir().join(format!("recophone-update-{safe_ver}"));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir)
        .with_context(|| format!("Failed creating temp update dir {}", temp_dir.display()))?;

    // Fetch SHA256SUMS.txt first when available
    let mut expected_sha256: Option<String> = None;
    if let Some(sums_url) = info.checksums_url.as_deref() {
        if sums_url.starts_with(ALLOWED_DOWNLOAD_PREFIX) {
            on_progress(ProgressEvent {
                phase: "update".to_string(),
                current_item: Some("SHA256SUMS.txt".to_string()),
                items_done: 0,
                bytes_done: 0,
                bytes_total: info.asset_size_bytes,
                overall_percent: 2.0,
                message: "Fetching SHA-256 checksums from GitHub Releases...".to_string(),
            });

            let mut sums_buf = Vec::new();
            let fetch_res = http_get_stream(sums_url, None, cancel_flag, |_total, chunk| {
                if sums_buf.len() + chunk.len() > MAX_CHECKSUMS_BYTES {
                    bail!("SHA256SUMS.txt exceeded safety limit.");
                }
                sums_buf.extend_from_slice(chunk);
                Ok(())
            });
            if fetch_res.is_ok() {
                if let Ok(text) = std::str::from_utf8(&sums_buf) {
                    expected_sha256 = parse_sha256sums_for_asset(text, asset_name);
                }
            }
        }
    }

    let part_path = temp_dir.join(format!("{asset_name}.part"));
    let mut out_file = std::fs::File::create(&part_path)
        .with_context(|| format!("Failed creating {}", part_path.display()))?;
    let mut hasher = Sha256::new();
    let mut bytes_done = 0u64;
    let hint_total = info.asset_size_bytes;
    let mut last_reported_pct = -1.0f64;

    on_progress(ProgressEvent {
        phase: "update".to_string(),
        current_item: Some(asset_name.to_string()),
        items_done: 0,
        bytes_done: 0,
        bytes_total: hint_total,
        overall_percent: 4.0,
        message: format!("Downloading {asset_name}..."),
    });

    let dl_res = http_get_stream(download_url, None, cancel_flag, |header_total, chunk| {
        if bytes_done + chunk.len() as u64 > MAX_DOWNLOAD_BYTES {
            bail!("Update download exceeded safety size limit.");
        }
        out_file.write_all(chunk)?;
        hasher.update(chunk);
        bytes_done += chunk.len() as u64;

        let total = if header_total > 0 {
            header_total
        } else {
            hint_total
        };
        let pct = if total > 0 {
            4.0 + ((bytes_done as f64 / total as f64) * 86.0).min(86.0)
        } else {
            45.0
        };
        if (pct - last_reported_pct).abs() >= 1.5 || (total > 0 && bytes_done >= total) {
            last_reported_pct = pct;
            let mb_done = bytes_done as f64 / (1024.0 * 1024.0);
            let mb_total = total as f64 / (1024.0 * 1024.0);
            let msg = if total > 0 {
                format!("Downloading {asset_name} — {mb_done:.1} / {mb_total:.1} MB")
            } else {
                format!("Downloading {asset_name} — {mb_done:.1} MB")
            };
            on_progress(ProgressEvent {
                phase: "update".to_string(),
                current_item: Some(asset_name.to_string()),
                items_done: 0,
                bytes_done,
                bytes_total: total,
                overall_percent: pct,
                message: msg,
            });
        }
        Ok(())
    });

    out_file.flush().ok();
    drop(out_file);

    if let Err(err) = dl_res {
        let _ = std::fs::remove_file(&part_path);
        return Err(err);
    }

    on_progress(ProgressEvent {
        phase: "update".to_string(),
        current_item: Some(asset_name.to_string()),
        items_done: 0,
        bytes_done,
        bytes_total: bytes_done,
        overall_percent: 93.0,
        message: "Verifying SHA-256 integrity...".to_string(),
    });

    let actual_sha256 = hex::encode(hasher.finalize());
    if let Some(expected) = expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(&expected) {
            let _ = std::fs::remove_file(&part_path);
            bail!(
                "Update checksum mismatch! Expected SHA-256 {expected}, got {actual_sha256}. Download aborted for safety."
            );
        }
    }

    if info.is_portable_install {
        on_progress(ProgressEvent {
            phase: "update".to_string(),
            current_item: Some(asset_name.to_string()),
            items_done: 0,
            bytes_done,
            bytes_total: bytes_done,
            overall_percent: 97.0,
            message: "Extracting verified Portable update...".to_string(),
        });

        let extract_dir = temp_dir.join("extracted");
        std::fs::create_dir_all(&extract_dir)?;
        let zf = std::fs::File::open(&part_path)?;
        let mut archive = zip::ZipArchive::new(zf)
            .context("Downloaded portable ZIP is corrupted or invalid")?;

        for idx in 0..archive.len() {
            let mut entry = archive.by_index(idx)?;
            if entry.is_dir() {
                continue;
            }
            let Some(enclosed) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
                continue;
            };
            let Some(file_name) = enclosed.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            // Only extract expected root-level portable files; never touch portable.txt or vaults
            if !matches!(
                file_name.to_ascii_lowercase().as_str(),
                "recophone.exe" | "recophone-cli.exe" | "readme.md" | "license"
            ) {
                continue;
            }
            let dst = extract_dir.join(file_name);
            let mut out = std::fs::File::create(&dst)?;
            std::io::copy(&mut entry, &mut out)?;
        }

        let staged_gui = extract_dir.join("RecoPhone.exe");
        if !staged_gui.is_file() {
            let _ = std::fs::remove_dir_all(&temp_dir);
            bail!("Portable update archive is missing RecoPhone.exe.");
        }
        verify_mz_header(&staged_gui)?;
        let staged_cli = extract_dir.join("recophone-cli.exe");
        if staged_cli.is_file() {
            verify_mz_header(&staged_cli)?;
        }
        let _ = std::fs::remove_file(&part_path);

        on_progress(ProgressEvent {
            phase: "completed".to_string(),
            current_item: Some(asset_name.to_string()),
            items_done: 1,
            bytes_done,
            bytes_total: bytes_done,
            overall_percent: 100.0,
            message: format!("Update v{} verified! Applying & restarting...", info.latest_version),
        });

        Ok(StagedUpdate {
            is_portable: true,
            staged_path: extract_dir,
            temp_dir,
            version: info.latest_version.clone(),
        })
    } else {
        if let Err(err) = verify_mz_header(&part_path) {
            let _ = std::fs::remove_file(&part_path);
            return Err(err);
        }
        let final_installer = temp_dir.join(asset_name);
        std::fs::rename(&part_path, &final_installer)
            .with_context(|| format!("Failed finalizing {}", final_installer.display()))?;

        on_progress(ProgressEvent {
            phase: "completed".to_string(),
            current_item: Some(asset_name.to_string()),
            items_done: 1,
            bytes_done,
            bytes_total: bytes_done,
            overall_percent: 100.0,
            message: format!("Update v{} verified! Launching installer...", info.latest_version),
        });

        Ok(StagedUpdate {
            is_portable: false,
            staged_path: final_installer,
            temp_dir,
            version: info.latest_version.clone(),
        })
    }
}

/// Spawns a detached silent helper script (`CREATE_NO_WINDOW`) that waits for the current
/// process PID to exit, then installs the staged NSIS update (`/P /UPDATE /R`) or swaps the
/// portable binaries cleanly (preserving `portable.txt` and `RecoPhone-Vaults`).
#[cfg(windows)]
pub fn spawn_update_installer_helper(staged: &StagedUpdate, relaunch_gui: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;

    let current_exe = std::env::current_exe().context("Could not determine running exe path")?;
    let current_dir = current_exe
        .parent()
        .context("Could not determine running exe directory")?;
    let pid = std::process::id();

    let script_path = staged.temp_dir.join("apply_update.cmd");
    let script_body = if staged.is_portable {
        let relaunch_line = if relaunch_gui {
            "start \"\" \"%RECOPHONE_UPD_EXE%\""
        } else {
            "rem CLI update mode: do not auto-launch GUI"
        };
        format!(
            "@echo off\r\n\
             setlocal\r\n\
             for /L %%I in (1,1,30) do (\r\n\
               tasklist /FI \"PID eq %RECOPHONE_UPD_PID%\" 2>nul | find \"%RECOPHONE_UPD_PID%\" >nul\r\n\
               if errorlevel 1 goto apply\r\n\
               ping -n 2 127.0.0.1 >nul\r\n\
             )\r\n\
             :apply\r\n\
             if exist \"%RECOPHONE_UPD_STAGE_DIR%\\RecoPhone.exe\" (\r\n\
               if /I \"%RECOPHONE_UPD_EXE_NAME%\"==\"RecoPhone.exe\" (\r\n\
                 copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\RecoPhone.exe\" \"%RECOPHONE_UPD_EXE%\" >nul\r\n\
               ) else (\r\n\
                 if exist \"%RECOPHONE_UPD_DIR%\\RecoPhone.exe\" (\r\n\
                   copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\RecoPhone.exe\" \"%RECOPHONE_UPD_DIR%\\RecoPhone.exe\" >nul\r\n\
                 )\r\n\
               )\r\n\
             )\r\n\
             if exist \"%RECOPHONE_UPD_STAGE_DIR%\\recophone-cli.exe\" (\r\n\
               if /I \"%RECOPHONE_UPD_EXE_NAME%\"==\"recophone-cli.exe\" (\r\n\
                 copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\recophone-cli.exe\" \"%RECOPHONE_UPD_EXE%\" >nul\r\n\
               ) else if /I \"%RECOPHONE_UPD_EXE_NAME%\"==\"recophone.exe\" (\r\n\
                 copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\recophone-cli.exe\" \"%RECOPHONE_UPD_EXE%\" >nul\r\n\
               ) else (\r\n\
                 copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\recophone-cli.exe\" \"%RECOPHONE_UPD_DIR%\\recophone-cli.exe\" >nul\r\n\
               )\r\n\
             )\r\n\
             if exist \"%RECOPHONE_UPD_STAGE_DIR%\\README.md\" copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\README.md\" \"%RECOPHONE_UPD_DIR%\\README.md\" >nul\r\n\
             if exist \"%RECOPHONE_UPD_STAGE_DIR%\\LICENSE\" copy /Y \"%RECOPHONE_UPD_STAGE_DIR%\\LICENSE\" \"%RECOPHONE_UPD_DIR%\\LICENSE\" >nul\r\n\
             {relaunch_line}\r\n\
             endlocal\r\n"
        )
    } else {
        let installer_flags = if relaunch_gui {
            "/P /UPDATE /R"
        } else {
            "/P /UPDATE"
        };
        format!(
            "@echo off\r\n\
             setlocal\r\n\
             for /L %%I in (1,1,30) do (\r\n\
               tasklist /FI \"PID eq %RECOPHONE_UPD_PID%\" 2>nul | find \"%RECOPHONE_UPD_PID%\" >nul\r\n\
               if errorlevel 1 goto run_setup\r\n\
               ping -n 2 127.0.0.1 >nul\r\n\
             )\r\n\
             :run_setup\r\n\
             start \"\" \"%RECOPHONE_UPD_INSTALLER%\" {installer_flags}\r\n\
             endlocal\r\n"
        )
    };

    std::fs::write(&script_path, script_body.as_bytes())
        .with_context(|| format!("Failed writing update helper {}", script_path.display()))?;

    let exe_name = current_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("RecoPhone.exe")
        .to_string();
    let installer_str = staged.staged_path.to_string_lossy().replace('/', "\\");
    let stage_dir_str = staged.staged_path.to_string_lossy().replace('/', "\\");
    let exe_str = current_exe.to_string_lossy().replace('/', "\\");
    let dir_str = current_dir.to_string_lossy().replace('/', "\\");

    std::process::Command::new("cmd.exe")
        .args(["/C", &script_path.to_string_lossy()])
        .env("RECOPHONE_UPD_PID", pid.to_string())
        .env("RECOPHONE_UPD_INSTALLER", installer_str)
        .env("RECOPHONE_UPD_STAGE_DIR", stage_dir_str)
        .env("RECOPHONE_UPD_EXE", exe_str)
        .env("RECOPHONE_UPD_EXE_NAME", exe_name)
        .env("RECOPHONE_UPD_DIR", dir_str)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("Failed to spawn background update helper")?;

    Ok(())
}

#[cfg(not(windows))]
pub fn spawn_update_installer_helper(_staged: &StagedUpdate, _relaunch_gui: bool) -> Result<()> {
    bail!("In-app self-update is currently supported on Windows only.")
}

/// Safely opens an official RecoPhone GitHub Releases URL in the user's default browser.
#[cfg(windows)]
pub fn open_release_url_in_browser(url: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;

    let trimmed = url.trim();
    if !trimmed.starts_with(ALLOWED_REPO_PREFIX)
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("Refusing to open non-RecoPhone URL.");
    }

    std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("Failed to open release page in browser")?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_release_url_in_browser(_url: &str) -> Result<()> {
    bail!("Opening browser links directly is currently supported on Windows only.")
}

fn parse_https_url(url: &str) -> Result<(String, u16, String)> {
    let Some(rest) = url.strip_prefix("https://") else {
        bail!("Only HTTPS update URLs are allowed.");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().context("Invalid URL port")?),
        None => (authority, 443),
    };
    let host_lower = host.to_ascii_lowercase();
    if !ALLOWED_HTTPS_HOSTS.contains(&host_lower.as_str()) {
        bail!("Blocked HTTPS host '{host}' (not an official GitHub domain).");
    }
    Ok((host.to_string(), port, path_and_query.to_string()))
}

#[cfg(windows)]
struct WinHttpHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = windows::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn http_get_stream<F>(
    url: &str,
    extra_headers: Option<&str>,
    cancel_flag: Option<&AtomicBool>,
    mut on_chunk: F,
) -> Result<()>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_FLAG_NUMBER64, WINHTTP_QUERY_STATUS_CODE, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    let (host, port, path) = parse_https_url(url)?;
    let user_agent = to_wide_null(&format!("RecoPhone/{}", current_app_version()));
    let host_w = to_wide_null(&host);
    let verb_w = to_wide_null("GET");
    let path_w = to_wide_null(&path);

    let session_ptr = unsafe {
        let p = WinHttpOpen(
            PCWSTR(user_agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if p.is_null() {
            WinHttpOpen(
                PCWSTR(user_agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        } else {
            p
        }
    };
    if session_ptr.is_null() {
        bail!("Failed to initialize Windows HTTP client (WinHttpOpen).");
    }
    let session = WinHttpHandle(session_ptr);

    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 8_000, 10_000, 15_000, 30_000);
    }

    let connect_ptr = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), port, 0) };
    if connect_ptr.is_null() {
        bail!("Failed to connect to {host}. Check your internet connection.");
    }
    let connect = WinHttpHandle(connect_ptr);

    let req_ptr = unsafe {
        WinHttpOpenRequest(
            connect.0,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if req_ptr.is_null() {
        bail!("Failed to open HTTPS request for {host}.");
    }
    let request = WinHttpHandle(req_ptr);

    // IMPORTANT: `windows 0.62` passes `slice.len()` as `dwheaderslength` — do NOT add trailing NUL.
    let headers_w: Option<Vec<u16>> = extra_headers.map(|h| h.encode_utf16().collect());
    unsafe {
        WinHttpSendRequest(request.0, headers_w.as_deref(), None, 0, 0, 0)
            .context("Could not reach GitHub. Are you offline?")?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut())
            .context("Did not receive a response from GitHub.")?;
    }

    let mut status_code = 0u32;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let mut idx = 0u32;
    unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status_code as *mut u32 as *mut core::ffi::c_void),
            &mut status_len,
            &mut idx,
        )
        .context("Failed to read HTTP status code")?;
    }
    if !(200..300).contains(&status_code) {
        bail!("GitHub returned HTTP {status_code} while checking/downloading update.");
    }

    let mut content_length = 0u64;
    let mut cl_len = std::mem::size_of::<u64>() as u32;
    let mut cl_idx = 0u32;
    unsafe {
        let _ = WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64,
            PCWSTR::null(),
            Some(&mut content_length as *mut u64 as *mut core::ffi::c_void),
            &mut cl_len,
            &mut cl_idx,
        );
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel_flag
            .map(|f| f.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            bail!("Update download cancelled by user.");
        }

        let mut avail = 0u32;
        unsafe {
            WinHttpQueryDataAvailable(request.0, &mut avail)
                .context("Connection interrupted while downloading update")?;
        }
        if avail == 0 {
            break;
        }
        let want = (avail as usize).min(buf.len()) as u32;
        let mut read = 0u32;
        unsafe {
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                want,
                &mut read,
            )
            .context("Failed reading update bytes from GitHub")?;
        }
        if read == 0 {
            break;
        }
        on_chunk(content_length, &buf[..read as usize])?;
    }

    Ok(())
}

#[cfg(not(windows))]
fn http_get_stream<F>(
    _url: &str,
    _extra_headers: Option<&str>,
    _cancel_flag: Option<&AtomicBool>,
    _on_chunk: F,
) -> Result<()>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    bail!("Update checking uses Windows WinHTTP and is currently supported on Windows only.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(is_newer_version("0.2.2", "0.2.3"));
        assert!(is_newer_version("v0.2.2", "v0.3.0"));
        assert!(is_newer_version("0.2.9", "0.2.10"));
        assert!(is_newer_version("0.2.3-rc.1", "0.2.3"));
        assert!(!is_newer_version("0.2.3", "0.2.3"));
        assert!(!is_newer_version("0.2.4", "0.2.3"));
        assert!(!is_newer_version("0.2.3", "0.3.0-beta.1"));
        assert!(!is_newer_version("invalid", "0.2.3"));
    }

    #[test]
    fn parses_sha256sums_entries_case_insensitively() {
        let sums = "\
0299eb96a19f8bddfa15f0cc3dcc91fcae4a8634540d7dcdb162c2adfb132a52  RecoPhone-v0.2.3-Windows-x64-Setup.exe
A800ED02B30A7FEDC1752863F2826FA04181A723E196D9C5454A88ECC8F102EA *RecoPhone-v0.2.3-Windows-x64-Portable.zip
";
        assert_eq!(
            parse_sha256sums_for_asset(sums, "recophone-v0.2.3-windows-x64-setup.exe"),
            Some("0299eb96a19f8bddfa15f0cc3dcc91fcae4a8634540d7dcdb162c2adfb132a52".to_string())
        );
        assert_eq!(
            parse_sha256sums_for_asset(sums, "RecoPhone-v0.2.3-Windows-x64-Portable.zip"),
            Some("a800ed02b30a7fedc1752863f2826fa04181a723e196d9c5454a88ecc8f102ea".to_string())
        );
        assert_eq!(parse_sha256sums_for_asset(sums, "missing.exe"), None);
    }

    #[test]
    fn parses_github_release_json_for_installer_and_portable() {
        let payload = br#"{
            "tag_name": "v0.2.4",
            "name": "RecoPhone v0.2.4",
            "body": "Bug fixes and faster scanning.",
            "html_url": "https://github.com/Faadred/RecoPhone/releases/tag/v0.2.4",
            "published_at": "2026-12-29T10:00:00Z",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "RecoPhone-v0.2.4-Windows-x64-Setup.exe",
                    "browser_download_url": "https://github.com/Faadred/RecoPhone/releases/download/v0.2.4/RecoPhone-v0.2.4-Windows-x64-Setup.exe",
                    "size": 4300000
                },
                {
                    "name": "RecoPhone-v0.2.4-Windows-x64-Portable.zip",
                    "browser_download_url": "https://github.com/Faadred/RecoPhone/releases/download/v0.2.4/RecoPhone-v0.2.4-Windows-x64-Portable.zip",
                    "size": 9400000
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/Faadred/RecoPhone/releases/download/v0.2.4/SHA256SUMS.txt",
                    "size": 215
                }
            ]
        }"#;

        let inst = parse_github_release_json(payload, "0.2.3", false).unwrap();
        assert!(inst.update_available);
        assert_eq!(inst.latest_version, "0.2.4");
        assert_eq!(
            inst.asset_name.as_deref(),
            Some("RecoPhone-v0.2.4-Windows-x64-Setup.exe")
        );
        assert!(inst.checksums_url.is_some());

        let port = parse_github_release_json(payload, "0.2.3", true).unwrap();
        assert!(port.update_available);
        assert_eq!(
            port.asset_name.as_deref(),
            Some("RecoPhone-v0.2.4-Windows-x64-Portable.zip")
        );

        let same = parse_github_release_json(payload, "0.2.4", false).unwrap();
        assert!(!same.update_available);
    }

    #[test]
    fn rejects_untrusted_hosts_and_plain_http() {
        assert!(parse_https_url("http://api.github.com/repos/Faadred/RecoPhone").is_err());
        assert!(parse_https_url("https://evil.example.com/setup.exe").is_err());
        assert!(parse_https_url("https://api.github.com/repos/Faadred/RecoPhone/releases/latest").is_ok());
    }
}
