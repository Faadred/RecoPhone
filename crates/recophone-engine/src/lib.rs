//! Unified RecoPhone Forensic Orchestrator & Safe Export Engine.
//!
//! Combines Live USB / AFC Snapshots, Historical PC Backup Diffing, `.zip` & Magic-Byte File Carving,
//! Thumbnail Salvaging, and Raw SQLite WAL/Freelist Deleted-Record Carving into one searchable catalog.

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use recophone_carver_files::{
    extract_zip_member_bytes, read_recovered_blob_bytes, scan_vault_files,
};
use recophone_manifest::{LoadedVaultVfs, index_vault_readonly};
use recophone_sqlite_carver::scan_vault_sqlite_databases;
use recophone_types::{
    DataCategory, DiscoveredVault, ExportReport, ProgressEvent, RecoveredItem, RecoveredPayload,
    ScanCatalog, ScanSummary, VaultSourceKind,
};
use recophone_vault_diff::{diff_missing_entries, discover_local_vaults, inspect_vault_metadata};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub vault_paths: Vec<PathBuf>,
    pub backup_password: Option<String>,
    pub include_historical_diff: bool,
    pub include_active_items: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            vault_paths: Vec::new(),
            backup_password: None,
            include_historical_diff: true,
            include_active_items: true,
        }
    }
}

/// Runs the complete forensic scan pipeline across the specified vault(s) and optional historical PC backup vaults.
pub fn run_forensic_scan(
    opts: &ScanOptions,
    on_progress: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Result<ScanCatalog> {
    let mut warnings = Vec::new();
    let mut vaults_to_scan: Vec<DiscoveredVault> = Vec::new();

    if opts.vault_paths.is_empty() {
        vaults_to_scan = discover_local_vaults(&[]);
    } else {
        for p in &opts.vault_paths {
            if let Some(v) = inspect_vault_metadata(p, VaultSourceKind::LiveUsbSnapshot) {
                vaults_to_scan.push(v);
            } else {
                // Might be a parent folder containing `<UDID>` subdirectories
                let sub = discover_local_vaults(std::slice::from_ref(p));
                for sv in sub {
                    if sv.path.starts_with(&*p.to_string_lossy())
                        && !vaults_to_scan.iter().any(|x| x.path == sv.path)
                    {
                        vaults_to_scan.push(sv);
                    }
                }
            }
        }
    }

    if vaults_to_scan.is_empty() {
        bail!("No forensic snapshots or local iOS backup vaults found to scan.");
    }

    let mut loaded_list: Vec<(DiscoveredVault, LoadedVaultVfs)> = Vec::new();
    let total_v = vaults_to_scan.len().max(1);

    for (idx, vmeta) in vaults_to_scan.iter().enumerate() {
        (on_progress)(ProgressEvent {
            phase: "index_vault".into(),
            current_item: Some(vmeta.path.clone()),
            items_done: idx as u64,
            bytes_done: 0,
            bytes_total: 0,
            overall_percent: (idx as f64 / total_v as f64) * 35.0,
            message: format!(
                "Indexing vault {} ({})...",
                vmeta.friendly_model.as_deref().unwrap_or(&vmeta.udid),
                vmeta.source_kind.label()
            ),
        });

        match index_vault_readonly(Path::new(&vmeta.path), opts.backup_password.as_deref()) {
            Ok(vfs) => loaded_list.push((vmeta.clone(), vfs)),
            Err(e) => {
                warnings.push(format!("Could not index vault {}: {e}", vmeta.path));
            }
        }
    }

    let mut all_items: Vec<RecoveredItem> = Vec::new();

    // Identify primary (most recent / live USB) vault vs older historical vaults for diffing
    let primary_idx = loaded_list
        .iter()
        .position(|(m, _)| {
            matches!(
                m.source_kind,
                VaultSourceKind::LiveUsbSnapshot | VaultSourceKind::AfcTriageDump
            )
        })
        .unwrap_or(0);

    for (idx, (vmeta, vfs)) in loaded_list.iter().enumerate() {
        let base_pct = 35.0 + (idx as f64 / loaded_list.len().max(1) as f64) * 55.0;

        // If we have multiple vaults and `idx != primary_idx` and `include_historical_diff` is set,
        // compute missing files against primary if they share a primary snapshot; ALSO still carve deleted SQLite records from every vault!
        let diff_set: Option<HashSet<(String, String)>> =
            if opts.include_historical_diff && loaded_list.len() > 1 && idx != primary_idx {
                let (_, primary_vfs) = &loaded_list[primary_idx];
                let missing = diff_missing_entries(vfs, primary_vfs);
                Some(
                    missing
                        .into_iter()
                        .map(|e| (e.domain.clone(), e.relative_path.clone()))
                        .collect(),
                )
            } else {
                None
            };

        (on_progress)(ProgressEvent {
            phase: "carve_files".into(),
            current_item: Some(vmeta.path.clone()),
            items_done: all_items.len() as u64,
            bytes_done: 0,
            bytes_total: 0,
            overall_percent: base_pct,
            message: format!(
                "Scanning .ZIP archives, FileProvider trash, magic-byte blobs & thumbnails in {}...",
                vmeta.friendly_model.as_deref().unwrap_or(&vmeta.udid)
            ),
        });

        let mut file_items = scan_vault_files(vmeta, vfs, diff_set.as_ref());
        if !opts.include_active_items {
            file_items.retain(|i| i.is_deleted_or_recovered || i.category == DataCategory::ZipAndArchive);
        }
        all_items.extend(file_items);

        (on_progress)(ProgressEvent {
            phase: "carve_sqlite".into(),
            current_item: Some(vmeta.path.clone()),
            items_done: all_items.len() as u64,
            bytes_done: 0,
            bytes_total: 0,
            overall_percent: base_pct + 20.0,
            message: format!(
                "Carving deleted SQLite WAL frames & B-tree freelist records in {}...",
                vmeta.friendly_model.as_deref().unwrap_or(&vmeta.udid)
            ),
        });

        let sql_items = scan_vault_sqlite_databases(vmeta, vfs, opts.include_active_items);
        all_items.extend(sql_items);
    }

    // Sort: deleted/recovered items & .ZIP archives first, then by timestamp descending
    all_items.sort_by(|a, b| {
        b.is_deleted_or_recovered
            .cmp(&a.is_deleted_or_recovered)
            .then_with(|| {
                (b.category == DataCategory::ZipAndArchive)
                    .cmp(&(a.category == DataCategory::ZipAndArchive))
            })
            .then_with(|| b.timestamp.unwrap_or(0).cmp(&a.timestamp.unwrap_or(0)))
    });

    let mut by_category = BTreeMap::new();
    let mut by_origin = BTreeMap::new();
    let mut deleted_count = 0usize;
    let mut zip_count = 0usize;

    for item in &all_items {
        if item.is_deleted_or_recovered {
            deleted_count += 1;
        }
        if item.category == DataCategory::ZipAndArchive {
            zip_count += 1;
        }
        *by_category
            .entry(item.category.slug().to_string())
            .or_insert(0) += 1;
        *by_origin
            .entry(item.origin.badge_label().to_string())
            .or_insert(0) += 1;
    }

    let summary = ScanSummary {
        vaults_scanned: loaded_list.into_iter().map(|(m, _)| m).collect(),
        total_items: all_items.len(),
        deleted_or_recovered_items: deleted_count,
        zip_archives_found: zip_count,
        by_category,
        by_origin,
        warnings,
    };

    (on_progress)(ProgressEvent {
        phase: "completed".into(),
        current_item: None,
        items_done: all_items.len() as u64,
        bytes_done: 0,
        bytes_total: 0,
        overall_percent: 100.0,
        message: format!(
            "Forensic scan complete: {} items cataloged ({} deleted/salvaged, {} ZIP/archive files).",
            summary.total_items, summary.deleted_or_recovered_items, summary.zip_archives_found
        ),
    });

    Ok(ScanCatalog {
        summary,
        items: all_items,
    })
}

/// Returns a base64 data URL or UTF-8 text preview for an item in the UI (capped at 12 MB for instant rendering).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemPreviewData {
    pub mime_type: String,
    pub data_base64: Option<String>,
    pub text_preview: Option<String>,
    pub truncated: bool,
}

pub fn generate_item_preview(
    item: &RecoveredItem,
    password: Option<&str>,
) -> Result<ItemPreviewData> {
    match &item.payload {
        RecoveredPayload::StructuredRecord { body_text, .. } => Ok(ItemPreviewData {
            mime_type: "text/plain".into(),
            data_base64: None,
            text_preview: Some(body_text.clone()),
            truncated: false,
        }),
        RecoveredPayload::FileBlob { mime_type, .. } => {
            let bytes = read_recovered_blob_bytes(item, password)?;
            let max_preview = 12 * 1024 * 1024;
            let truncated = bytes.len() > max_preview;
            let slice = &bytes[..bytes.len().min(max_preview)];

            if mime_type.starts_with("text/")
                || item.original_path.ends_with(".txt")
                || item.original_path.ends_with(".csv")
                || item.original_path.ends_with(".json")
            {
                return Ok(ItemPreviewData {
                    mime_type: mime_type.clone(),
                    data_base64: None,
                    text_preview: Some(String::from_utf8_lossy(slice).to_string()),
                    truncated,
                });
            }

            Ok(ItemPreviewData {
                mime_type: mime_type.clone(),
                data_base64: Some(BASE64.encode(slice)),
                text_preview: None,
                truncated,
            })
        }
    }
}

/// Extracts a single member file from inside a recovered `.zip` archive (even if the `.zip` had a damaged Central Directory!)
/// and writes it to `output_file_path`.
pub fn export_single_zip_member(
    zip_item: &RecoveredItem,
    member_name: &str,
    output_file_path: &Path,
    password: Option<&str>,
) -> Result<u64> {
    let zip_bytes = read_recovered_blob_bytes(zip_item, password)?;
    let member_bytes = extract_zip_member_bytes(&zip_bytes, member_name)?;
    if let Some(parent) = output_file_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_file_path, &member_bytes)?;
    Ok(member_bytes.len() as u64)
}

/// Safely exports all selected `RecoveredItem`s into `destination_dir`, organized by category subfolder,
/// generating both `recovery_manifest.json` (with SHA-256 hashes) and a clean standalone `recovery_report.html`.
pub fn export_recovered_items(
    items: &[RecoveredItem],
    destination_dir: &Path,
    password: Option<&str>,
) -> Result<ExportReport> {
    std::fs::create_dir_all(destination_dir).with_context(|| {
        format!(
            "Failed to create export folder {}",
            destination_dir.display()
        )
    })?;

    let mut exported_files_count = 0usize;
    let mut exported_records_count = 0usize;
    let mut total_bytes_written = 0u64;
    let mut errors = Vec::new();
    let mut manifest_entries = Vec::new();
    let mut html_rows = String::new();

    for (idx, item) in items.iter().enumerate() {
        let cat_folder = destination_dir.join(item.category.slug());
        let _ = std::fs::create_dir_all(&cat_folder);

        match &item.payload {
            RecoveredPayload::FileBlob { .. } => {
                match read_recovered_blob_bytes(item, password) {
                    Ok(bytes) => {
                        let safe_name = sanitize_filename(&item.title, idx);
                        let out_path = unique_output_path(&cat_folder, &safe_name);
                        match std::fs::write(&out_path, &bytes) {
                            Ok(()) => {
                                let sha = hex::encode(Sha256::digest(&bytes));
                                exported_files_count += 1;
                                total_bytes_written += bytes.len() as u64;
                                manifest_entries.push(serde_json::json!({
                                    "id": item.id,
                                    "category": item.category.label(),
                                    "origin": item.origin.badge_label(),
                                    "original_domain": item.domain,
                                    "original_path": item.original_path,
                                    "exported_path": out_path.to_string_lossy(),
                                    "size_bytes": bytes.len(),
                                    "sha256": sha,
                                }));
                                html_rows.push_str(&format!(
                                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} bytes</td></tr>\n",
                                    html_escape(item.category.label()),
                                    html_escape(item.origin.badge_label()),
                                    html_escape(&item.title),
                                    html_escape(&item.original_path),
                                    bytes.len()
                                ));
                            }
                            Err(e) => errors.push(format!("Write failed for {}: {e}", item.title)),
                        }
                    }
                    Err(e) => errors.push(format!("Read/decrypt failed for {}: {e}", item.title)),
                }
            }
            RecoveredPayload::StructuredRecord {
                body_text,
                sender_or_author,
                recipient_or_chat,
                page_or_frame_info,
                ..
            } => {
                exported_records_count += 1;
                manifest_entries.push(serde_json::json!({
                    "id": item.id,
                    "category": item.category.label(),
                    "origin": item.origin.badge_label(),
                    "title": item.title,
                    "sender": sender_or_author,
                    "recipient": recipient_or_chat,
                    "forensic_location": page_or_frame_info,
                    "timestamp": item.timestamp,
                    "body_text": body_text,
                }));
                html_rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>Record</td></tr>\n",
                    html_escape(item.category.label()),
                    html_escape(item.origin.badge_label()),
                    html_escape(&item.title),
                    html_escape(body_text),
                    
                ));
            }
        }
    }

    // Write JSON forensic audit manifest
    let manifest_json_path = destination_dir.join("recovery_manifest.json");
    let manifest_doc = serde_json::json!({
        "generated_at": Utc::now().to_rfc3339(),
        "generator": "RecoPhone Pure-Rust Forensic Engine",
        "exported_files_count": exported_files_count,
        "exported_records_count": exported_records_count,
        "total_bytes_written": total_bytes_written,
        "items": manifest_entries,
    });
    let json_bytes = serde_json::to_vec_pretty(&manifest_doc)?;
    std::fs::write(&manifest_json_path, &json_bytes)?;
    total_bytes_written += json_bytes.len() as u64;

    // Write standalone HTML forensic report
    let html_report_path = destination_dir.join("recovery_report.html");
    let html_doc = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>RecoPhone Recovery Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  h1 {{ color: #38bdf8; }}
  .stats {{ display: flex; gap: 1.5rem; margin-bottom: 1.5rem; }}
  .card {{ background: #1e293b; padding: 1rem 1.5rem; border-radius: 10px; border: 1px solid #334155; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #334155; text-align: left; font-size: 0.9rem; word-break: break-word; }}
  th {{ background: #0284c7; color: white; }}
</style>
</head>
<body>
  <h1>RecoPhone — Data Recovery Report</h1>
  <div class="stats">
    <div class="card"><strong>Exported Files:</strong> {exported_files_count}</div>
    <div class="card"><strong>Recovered DB Records:</strong> {exported_records_count}</div>
    <div class="card"><strong>Total Bytes Written:</strong> {total_bytes_written}</div>
  </div>
  <table>
    <thead><tr><th>Category</th><th>Forensic Origin</th><th>Title</th><th>Path / Recovered Content</th><th>Size</th></tr></thead>
    <tbody>{html_rows}</tbody>
  </table>
</body>
</html>"#
    );
    std::fs::write(&html_report_path, html_doc.as_bytes())?;

    Ok(ExportReport {
        destination_dir: destination_dir.to_string_lossy().to_string(),
        exported_files_count,
        exported_records_count,
        total_bytes_written,
        manifest_json_path: manifest_json_path.to_string_lossy().to_string(),
        html_report_path: html_report_path.to_string_lossy().to_string(),
        errors,
    })
}

fn sanitize_filename(name: &str, fallback_idx: usize) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control()
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        format!("recovered_item_{fallback_idx}")
    } else {
        trimmed.to_string()
    }
}

fn unique_output_path(dir: &Path, filename: &str) -> PathBuf {
    let candidate = dir.join(filename);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = filename
        .rsplit_once('.')
        .map(|(s, e)| (s, Some(e)))
        .unwrap_or((filename, None));

    for n in 1..10_000 {
        let next_name = match ext {
            Some(e) => format!("{stem}_{n}.{e}"),
            None => format!("{stem}_{n}"),
        };
        let p = dir.join(next_name);
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{filename}_{}", std::process::id()))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub use recophone_vault_diff::discover_local_vaults as list_all_local_vaults;
