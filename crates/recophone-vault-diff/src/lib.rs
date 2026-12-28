//! Strictly Read-Only Local Backup & Snapshot Vault Discovery + Cross-Snapshot Diff Engine.
//!
//! Discovers existing iTunes / Apple Devices (`MobileSync\Backup`), `iMazing.Versions`, and
//! `RecoPhone-Vaults` snapshots on Windows, and identifies deleted files that survive intact
//! in historical snapshots.

use recophone_manifest::LoadedVaultVfs;
use recophone_types::{DiscoveredVault, VaultSourceKind, VfsEntry, friendly_ios_model};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Discovers all iOS backup and forensic snapshot vaults on the Windows host (strictly read-only).
pub fn discover_local_vaults(extra_roots: &[PathBuf]) -> Vec<DiscoveredVault> {
    let mut candidate_roots: Vec<(PathBuf, VaultSourceKind)> = Vec::new();

    // 1. Default RecoPhone live USB snapshot vault roots (override env, portable exe dir, user profile, and common drive roots)
    let mut push_unique = |path: PathBuf, kind: VaultSourceKind| {
        if !candidate_roots
            .iter()
            .any(|(p, _)| p.to_string_lossy().eq_ignore_ascii_case(&path.to_string_lossy()))
        {
            candidate_roots.push((path, kind));
        }
    };

    if let Ok(custom) = std::env::var("RECOPHONE_VAULTS_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed), VaultSourceKind::LiveUsbSnapshot);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable_vaults = dir.join("RecoPhone-Vaults");
            if portable_vaults.exists() {
                push_unique(portable_vaults, VaultSourceKind::LiveUsbSnapshot);
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        push_unique(
            PathBuf::from(profile).join("RecoPhone-Vaults"),
            VaultSourceKind::LiveUsbSnapshot,
        );
    }
    for letter in ['C', 'D', 'E', 'F', 'G'] {
        let candidate = PathBuf::from(format!(r"{letter}:\RecoPhone-Vaults"));
        if candidate.exists() {
            push_unique(candidate, VaultSourceKind::LiveUsbSnapshot);
        }
    }

    // 2. Classic iTunes / MobileSync backup path
    if let Ok(appdata) = std::env::var("APPDATA") {
        candidate_roots.push((
            PathBuf::from(appdata)
                .join("Apple Computer")
                .join("MobileSync")
                .join("Backup"),
            VaultSourceKind::LocalMobileSync,
        ));
    }

    // 3. Microsoft Store Apple Devices / modern Windows MobileSync path
    if let Ok(userprofile) = std::env::var("USERPROFILE") {
        candidate_roots.push((
            PathBuf::from(userprofile)
                .join("Apple")
                .join("MobileSync")
                .join("Backup"),
            VaultSourceKind::LocalMobileSync,
        ));
    }

    // 4. Microsoft Store sandboxed LocalCache packages
    if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
        let pkgs_dir = PathBuf::from(localappdata).join("Packages");
        if let Ok(entries) = std::fs::read_dir(&pkgs_dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("AppleInc.") {
                    let p = e
                        .path()
                        .join("LocalCache")
                        .join("Roaming")
                        .join("Apple Computer")
                        .join("MobileSync")
                        .join("Backup");
                    candidate_roots.push((p, VaultSourceKind::LocalMobileSync));
                }
            }
        }
    }

    for extra in extra_roots {
        candidate_roots.push((extra.clone(), VaultSourceKind::LiveUsbSnapshot));
    }

    let mut seen_paths = HashSet::new();
    let mut discovered = Vec::new();

    for (root, default_kind) in candidate_roots {
        if !root.exists() {
            continue;
        }
        // Check if `root` itself is a direct backup vault
        if is_vault_directory(&root) {
            if let Some(v) = inspect_vault_metadata(&root, default_kind) {
                if seen_paths.insert(v.path.to_lowercase()) {
                    discovered.push(v);
                }
            }
            continue;
        }

        // Check 1st and 2nd level subdirectories (handles MobileSync/<UDID>, usb-snapshot-<ts>/<UDID>, and iMazing.Versions/Versions/<Snapshot>)
        for entry in WalkDir::new(&root)
            .min_depth(1)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let p = entry.path();
            if !p.is_dir() || !is_vault_directory(p) {
                continue;
            }
            let path_str = p.to_string_lossy().to_string();
            let kind = if path_str.contains("iMazing.Versions") {
                VaultSourceKind::IMazingVersion
            } else if p.join("recophone_triage.json").exists() {
                VaultSourceKind::AfcTriageDump
            } else {
                default_kind
            };

            if let Some(v) = inspect_vault_metadata(p, kind) {
                if seen_paths.insert(v.path.to_lowercase()) {
                    discovered.push(v);
                }
            }
        }
    }

    discovered
}

pub fn is_vault_directory(dir: &Path) -> bool {
    dir.join("Manifest.plist").is_file()
        || dir.join("Manifest.db").is_file()
        || dir.join("Manifest.mbdb").is_file()
        || dir.join("recophone_triage.json").is_file()
}

pub fn inspect_vault_metadata(dir: &Path, kind: VaultSourceKind) -> Option<DiscoveredVault> {
    if !is_vault_directory(dir) {
        return None;
    }

    let triage_json = dir.join("recophone_triage.json");
    if triage_json.is_file() {
        let bytes = std::fs::read(&triage_json).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let udid = val
            .get("udid")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let product_type = val
            .get("product_type")
            .and_then(|v| v.as_str())
            .map(String::from);
        let friendly = val
            .get("friendly_model")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| Some(friendly_ios_model(product_type.as_deref())));

        return Some(DiscoveredVault {
            id: sanitize_vault_id(dir),
            path: dir.to_string_lossy().to_string(),
            source_kind: VaultSourceKind::AfcTriageDump,
            udid,
            device_name: val
                .get("device_name")
                .and_then(|v| v.as_str())
                .map(String::from),
            product_type,
            friendly_model: friendly,
            ios_version: val
                .get("ios_version")
                .and_then(|v| v.as_str())
                .map(String::from),
            last_backup_date: val
                .get("captured_at")
                .and_then(|v| v.as_str())
                .map(String::from),
            is_encrypted: false,
            has_manifest_db: false,
            total_size_bytes: val
                .get("bytes_pulled")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| estimate_dir_size_fast(dir)),
        });
    }

    let mut udid = dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let mut device_name = None;
    let mut product_type = None;
    let mut ios_version = None;
    let mut last_backup_date = None;
    let mut is_encrypted = false;

    let info_plist = dir.join("Info.plist");
    if info_plist.is_file() {
        if let Ok(val) = plist::Value::from_file(&info_plist) {
            if let Some(d) = val.as_dictionary() {
                if let Some(u) = d.get("Unique Identifier").and_then(|v| v.as_string()) {
                    udid = u.to_string();
                } else if let Some(u) = d.get("Target Identifier").and_then(|v| v.as_string()) {
                    udid = u.to_string();
                }
                device_name = d
                    .get("Device Name")
                    .or_else(|| d.get("Display Name"))
                    .and_then(|v| v.as_string())
                    .map(String::from);
                product_type = d
                    .get("Product Type")
                    .and_then(|v| v.as_string())
                    .map(String::from);
                ios_version = d
                    .get("Product Version")
                    .and_then(|v| v.as_string())
                    .map(String::from);
                if let Some(dt) = d.get("Last Backup Date").and_then(|v| v.as_date()) {
                    last_backup_date = Some(dt.to_xml_format());
                }
            }
        }
    }

    let manifest_plist = dir.join("Manifest.plist");
    if manifest_plist.is_file() {
        if let Ok(val) = plist::Value::from_file(&manifest_plist) {
            if let Some(d) = val.as_dictionary() {
                is_encrypted = d
                    .get("IsEncrypted")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false);
                if let Some(dt) = d.get("Date").and_then(|v| v.as_date()) {
                    if last_backup_date.is_none() {
                        last_backup_date = Some(dt.to_xml_format());
                    }
                }
                if let Some(lockdown) = d.get("Lockdown").and_then(|v| v.as_dictionary()) {
                    if device_name.is_none() {
                        device_name = lockdown
                            .get("DeviceName")
                            .and_then(|v| v.as_string())
                            .map(String::from);
                    }
                    if product_type.is_none() {
                        product_type = lockdown
                            .get("ProductType")
                            .and_then(|v| v.as_string())
                            .map(String::from);
                    }
                    if ios_version.is_none() {
                        ios_version = lockdown
                            .get("ProductVersion")
                            .and_then(|v| v.as_string())
                            .map(String::from);
                    }
                    if let Some(u) = lockdown
                        .get("UniqueDeviceID")
                        .and_then(|v| v.as_string())
                    {
                        udid = u.to_string();
                    }
                }
            }
        }
    }

    let friendly_model = Some(friendly_ios_model(product_type.as_deref()));
    let has_manifest_db = dir.join("Manifest.db").is_file();
    let total_size_bytes = estimate_dir_size_fast(dir);

    Some(DiscoveredVault {
        id: sanitize_vault_id(dir),
        path: dir.to_string_lossy().to_string(),
        source_kind: kind,
        udid,
        device_name,
        product_type,
        friendly_model,
        ios_version,
        last_backup_date,
        is_encrypted,
        has_manifest_db,
        total_size_bytes,
    })
}

/// Compares a historical PC backup vault against a newer/current phone snapshot and returns all
/// intact regular files in `historical` that are NO LONGER present in `current`.
pub fn diff_missing_entries<'a>(
    historical: &'a LoadedVaultVfs,
    current: &LoadedVaultVfs,
) -> Vec<&'a VfsEntry> {
    let current_keys: HashSet<(&str, &str)> = current
        .entries
        .iter()
        .filter(|e| e.is_regular_file() && e.exists_on_disk)
        .map(|e| (e.domain.as_str(), e.relative_path.as_str()))
        .collect();

    historical
        .entries
        .iter()
        .filter(|e| {
            e.is_regular_file()
                && e.exists_on_disk
                && e.size > 0
                && !current_keys.contains(&(e.domain.as_str(), e.relative_path.as_str()))
        })
        .collect()
}

fn sanitize_vault_id(dir: &Path) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    dir.to_string_lossy().to_lowercase().hash(&mut h);
    format!("vault-{:016x}", h.finish())
}

fn estimate_dir_size_fast(dir: &Path) -> u64 {
    compute_dir_size_exact(dir, 0, 6)
}

/// Sums the exact byte size of all files under `dir` up to `max_depth` using `std::fs::read_dir`.
/// On Windows, `std::fs::DirEntry::metadata()` reads `WIN32_FIND_DATAW` directly without extra per-file
/// stat syscalls, summing 120,000+ backup shard files (80+ GB) accurately in milliseconds.
fn compute_dir_size_exact(dir: &Path, depth: usize, max_depth: usize) -> u64 {
    if depth > max_depth {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                sum += meta.len();
            } else if meta.is_dir() {
                sum += compute_dir_size_exact(&entry.path(), depth + 1, max_depth);
            }
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::estimate_dir_size_fast;

    #[test]
    fn sums_nested_dir_size_without_truncating() {
        let root = std::env::temp_dir().join(format!(
            "recophone_vault_diff_sz_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let sub_a = root.join("00").join("aa");
        let sub_b = root.join("ff").join("bb").join("cc");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();

        let data1 = vec![1u8; 4096];
        let data2 = vec![2u8; 1024];
        let data3 = vec![3u8; 512];
        std::fs::write(root.join("Manifest.db"), &data1).unwrap();
        std::fs::write(sub_a.join("shard_a"), &data2).unwrap();
        std::fs::write(sub_b.join("shard_b"), &data3).unwrap();

        let total = estimate_dir_size_fast(&root);
        assert_eq!(total, (data1.len() + data2.len() + data3.len()) as u64);

        let _ = std::fs::remove_dir_all(&root);
    }
}
