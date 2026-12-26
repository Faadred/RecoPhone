//! Unified RecoPhone Forensic Orchestrator & Safe Export Engine.
//!
//! Combines Live USB / AFC Snapshots, Historical PC Backup Diffing, `.zip` & Magic-Byte File Carving,
//! Thumbnail Salvaging, and Raw SQLite WAL/Freelist Deleted-Record Carving into one searchable catalog.

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use recophone_carver_files::{
    decode_ithmb_frames_as_png, extract_embedded_jpeg_from_heic, extract_zip_member_bytes,
    read_recovered_blob_bytes, render_ithmb_contact_sheet_png, scan_vault_files,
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
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub vault_paths: Vec<PathBuf>,
    pub backup_password: Option<String>,
    pub include_historical_diff: bool,
    pub include_active_items: bool,
    #[serde(skip)]
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            vault_paths: Vec::new(),
            backup_password: None,
            include_historical_diff: true,
            include_active_items: true,
            cancel_flag: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportOptions {
    pub password: Option<String>,
    pub convert_heic_to_jpg: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            password: None,
            convert_heic_to_jpg: true,
        }
    }
}

fn check_cancelled(flag: Option<&Arc<AtomicBool>>) -> Result<()> {
    if flag.map(|f| f.load(Ordering::Relaxed)).unwrap_or(false) {
        bail!("Scan cancelled by user.");
    }
    Ok(())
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
        check_cancelled(opts.cancel_flag.as_ref())?;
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
        check_cancelled(opts.cancel_flag.as_ref())?;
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
        check_cancelled(opts.cancel_flag.as_ref())?;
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

/// Converts `.heic`/`.heif` image bytes into JPEG using Windows Imaging Component (WIC) when available,
/// falling back to extracting any embedded JPEG preview stream in pure Rust.
pub fn convert_heic_to_jpeg(heic_bytes: &[u8]) -> Option<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        if let Some(jpg) = wic_heic_to_jpeg_windows(heic_bytes) {
            return Some(jpg);
        }
    }
    extract_embedded_jpeg_from_heic(heic_bytes)
}

#[cfg(target_os = "windows")]
fn wic_heic_to_jpeg_windows(bytes: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_ContainerFormatJpeg, GUID_WICPixelFormat24bppBGR,
        IWICImagingFactory, WICBitmapDitherTypeNone, WICBitmapEncoderNoCache,
        WICBitmapPaletteTypeCustom, WICDecodeMetadataCacheOnLoad,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::HSTRING;

    unsafe {
        let com_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let did_init = com_hr.is_ok();

        let result = (|| -> Option<Vec<u8>> {
            let factory: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;

            let in_stream = factory.CreateStream().ok()?;
            in_stream.InitializeFromMemory(bytes).ok()?;

            let decoder = factory
                .CreateDecoderFromStream(&in_stream, std::ptr::null(), WICDecodeMetadataCacheOnLoad)
                .ok()?;
            let frame = decoder.GetFrame(0).ok()?;

            let converter = factory.CreateFormatConverter().ok()?;
            converter
                .Initialize(
                    &frame,
                    &GUID_WICPixelFormat24bppBGR,
                    WICBitmapDitherTypeNone,
                    None,
                    0.0,
                    WICBitmapPaletteTypeCustom,
                )
                .ok()?;

            let tmp_jpg = std::env::temp_dir().join(format!(
                "recophone_heic_{}_{}.jpg",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            let tmp_hstr = HSTRING::from(tmp_jpg.to_string_lossy().as_ref());

            let out_stream = factory.CreateStream().ok()?;
            // GENERIC_WRITE = 0x4000_0000
            out_stream.InitializeFromFilename(&tmp_hstr, 0x4000_0000).ok()?;

            let encoder = factory
                .CreateEncoder(&GUID_ContainerFormatJpeg, std::ptr::null())
                .ok()?;
            encoder.Initialize(&out_stream, WICBitmapEncoderNoCache).ok()?;

            let mut frame_encode = None;
            encoder
                .CreateNewFrame(&mut frame_encode, std::ptr::null_mut())
                .ok()?;
            let frame_encode = frame_encode?;
            frame_encode.Initialize(None).ok()?;
            frame_encode.WriteSource(&converter, std::ptr::null()).ok()?;
            frame_encode.Commit().ok()?;
            encoder.Commit().ok()?;
            drop(out_stream);

            let jpg_bytes = std::fs::read(&tmp_jpg).ok();
            let _ = std::fs::remove_file(&tmp_jpg);
            jpg_bytes
        })();

        if did_init {
            CoUninitialize();
        }
        result
    }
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
            let lp = item.original_path.to_ascii_lowercase();

            // Decode HEIC/HEIF -> JPEG for native WebView2 rendering
            if mime_type == "image/heic" || lp.ends_with(".heic") || lp.ends_with(".heif") {
                if let Some(jpg) = convert_heic_to_jpeg(&bytes) {
                    return Ok(ItemPreviewData {
                        mime_type: "image/jpeg".into(),
                        data_base64: Some(BASE64.encode(&jpg)),
                        text_preview: None,
                        truncated: false,
                    });
                }
            }

            // Decode Apple `.ithmb` thumbnail packs -> PNG contact sheet
            if mime_type == "application/x-apple-ithmb" || lp.ends_with(".ithmb") {
                if let Some(sheet_png) = render_ithmb_contact_sheet_png(&bytes, &item.original_path) {
                    return Ok(ItemPreviewData {
                        mime_type: "image/png".into(),
                        data_base64: Some(BASE64.encode(&sheet_png)),
                        text_preview: None,
                        truncated: false,
                    });
                }
            }

            let max_preview = 12 * 1024 * 1024;
            let truncated = bytes.len() > max_preview;
            let slice = &bytes[..bytes.len().min(max_preview)];

            if mime_type.starts_with("text/")
                || lp.ends_with(".txt")
                || lp.ends_with(".csv")
                || lp.ends_with(".json")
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
/// generating `recovery_manifest.json` (with SHA-256 hashes), `recovery_report.html`, and (when present)
/// `Contacts_Recovered.vcf`, `Calendar_Recovered.ics`, and `Chats_Transcript.html`.
pub fn export_recovered_items(
    items: &[RecoveredItem],
    destination_dir: &Path,
    password: Option<&str>,
) -> Result<ExportReport> {
    let opts = ExportOptions {
        password: password.map(String::from),
        convert_heic_to_jpg: true,
    };
    export_recovered_items_with_options(items, destination_dir, &opts)
}

pub fn export_recovered_items_with_options(
    items: &[RecoveredItem],
    destination_dir: &Path,
    opts: &ExportOptions,
) -> Result<ExportReport> {
    std::fs::create_dir_all(destination_dir).with_context(|| {
        format!(
            "Failed to create export folder {}",
            destination_dir.display()
        )
    })?;

    let password = opts.password.as_deref();
    let mut exported_files_count = 0usize;
    let mut exported_records_count = 0usize;
    let mut converted_photos_count = 0usize;
    let mut total_bytes_written = 0u64;
    let mut errors = Vec::new();
    let mut manifest_entries = Vec::new();
    let mut html_rows = String::new();

    let mut contact_vcards: Vec<String> = Vec::new();
    let mut calendar_events: Vec<String> = Vec::new();
    let mut chat_threads: BTreeMap<String, Vec<&RecoveredItem>> = BTreeMap::new();

    for (idx, item) in items.iter().enumerate() {
        let cat_folder = destination_dir.join(item.category.slug());
        let _ = std::fs::create_dir_all(&cat_folder);

        match &item.payload {
            RecoveredPayload::FileBlob { mime_type, .. } => {
                match read_recovered_blob_bytes(item, password) {
                    Ok(bytes) => {
                        let lp = item.original_path.to_ascii_lowercase();
                        let safe_name = sanitize_filename(&item.title, idx);

                        // Optional .HEIC/.HEIF -> .JPG conversion on export
                        let is_heic =
                            mime_type == "image/heic" || lp.ends_with(".heic") || lp.ends_with(".heif");
                        let (write_name, write_bytes) = if opts.convert_heic_to_jpg && is_heic {
                            if let Some(jpg) = convert_heic_to_jpeg(&bytes) {
                                let stem = safe_name
                                    .rsplit_once('.')
                                    .map(|(s, _)| s)
                                    .unwrap_or(&safe_name);
                                converted_photos_count += 1;
                                (format!("{stem}.jpg"), jpg)
                            } else {
                                (safe_name.clone(), bytes.clone())
                            }
                        } else {
                            (safe_name.clone(), bytes.clone())
                        };

                        let out_path = unique_output_path(&cat_folder, &write_name);
                        match std::fs::write(&out_path, &write_bytes) {
                            Ok(()) => {
                                let sha = hex::encode(Sha256::digest(&write_bytes));
                                exported_files_count += 1;
                                total_bytes_written += write_bytes.len() as u64;
                                manifest_entries.push(serde_json::json!({
                                    "id": item.id,
                                    "category": item.category.label(),
                                    "origin": item.origin.badge_label(),
                                    "original_domain": item.domain,
                                    "original_path": item.original_path,
                                    "exported_path": out_path.to_string_lossy(),
                                    "size_bytes": write_bytes.len(),
                                    "sha256": sha,
                                }));
                                html_rows.push_str(&format!(
                                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} bytes</td></tr>\n",
                                    html_escape(item.category.label()),
                                    html_escape(item.origin.badge_label()),
                                    html_escape(&write_name),
                                    html_escape(&item.original_path),
                                    write_bytes.len()
                                ));

                                // Unpack `.ithmb` thumbnail frames into PNG subfolder when requested
                                if opts.convert_heic_to_jpg
                                    && (mime_type == "application/x-apple-ithmb"
                                        || lp.ends_with(".ithmb"))
                                {
                                    let frames =
                                        decode_ithmb_frames_as_png(&bytes, &item.original_path, 200);
                                    if !frames.is_empty() {
                                        let stem = safe_name
                                            .rsplit_once('.')
                                            .map(|(s, _)| s)
                                            .unwrap_or(&safe_name);
                                        let thumbs_dir =
                                            cat_folder.join(format!("{stem}_thumbnails"));
                                        if std::fs::create_dir_all(&thumbs_dir).is_ok() {
                                            for (ti, frame_bytes) in frames.iter().enumerate() {
                                                let ext = if frame_bytes.starts_with(&[0xFF, 0xD8]) {
                                                    "jpg"
                                                } else {
                                                    "png"
                                                };
                                                let tpath = thumbs_dir
                                                    .join(format!("thumb_{:03}.{ext}", ti + 1));
                                                if std::fs::write(&tpath, frame_bytes).is_ok() {
                                                    converted_photos_count += 1;
                                                    total_bytes_written += frame_bytes.len() as u64;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => errors.push(format!("Write failed for {}: {e}", item.title)),
                        }
                    }
                    Err(e) => errors.push(format!("Read/decrypt failed for {}: {e}", item.title)),
                }
            }
            RecoveredPayload::StructuredRecord {
                db_path,
                table_or_source,
                body_text,
                sender_or_author,
                recipient_or_chat,
                page_or_frame_info,
                extra_fields,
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

                // Collect Contacts for `.vcf`
                if table_or_source == "ABPerson"
                    || db_path.to_ascii_lowercase().ends_with("addressbook.sqlitedb")
                {
                    contact_vcards.push(build_vcard_entry(item, extra_fields, body_text));
                }

                // Collect Calendar events for `.ics`
                if table_or_source == "CalendarItem" {
                    calendar_events.push(build_ics_event(item, extra_fields, body_text));
                }

                // Collect Messages & WhatsApp chats for chat-bubble transcript
                if matches!(
                    item.category,
                    DataCategory::Message | DataCategory::WhatsAppAndChat
                ) {
                    let thread_key = recipient_or_chat
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| sender_or_author.clone())
                        .unwrap_or_else(|| "Unknown Conversation".into());
                    chat_threads.entry(thread_key).or_default().push(item);
                }
            }
        }
    }

    // Write Contacts vCard (.vcf)
    let vcf_path = if !contact_vcards.is_empty() {
        let p = destination_dir.join("Contacts_Recovered.vcf");
        let content = contact_vcards.join("\r\n");
        std::fs::write(&p, content.as_bytes())?;
        total_bytes_written += content.len() as u64;
        Some(p.to_string_lossy().to_string())
    } else {
        None
    };

    // Write Calendar (.ics)
    let ics_path = if !calendar_events.is_empty() {
        let p = destination_dir.join("Calendar_Recovered.ics");
        let content = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//RecoPhone//iOS Recovery//EN\r\nCALSCALE:GREGORIAN\r\n{}\r\nEND:VCALENDAR\r\n",
            calendar_events.join("\r\n")
        );
        std::fs::write(&p, content.as_bytes())?;
        total_bytes_written += content.len() as u64;
        Some(p.to_string_lossy().to_string())
    } else {
        None
    };

    // Write Chat Bubble HTML transcript
    let chat_transcript_path = if !chat_threads.is_empty() {
        let p = destination_dir.join("Chats_Transcript.html");
        let html = build_chat_transcript_html(&mut chat_threads);
        std::fs::write(&p, html.as_bytes())?;
        total_bytes_written += html.len() as u64;
        Some(p.to_string_lossy().to_string())
    } else {
        None
    };

    // Write JSON forensic audit manifest
    let manifest_json_path = destination_dir.join("recovery_manifest.json");
    let manifest_doc = serde_json::json!({
        "generated_at": Utc::now().to_rfc3339(),
        "generator": "RecoPhone Pure-Rust Recovery Engine",
        "exported_files_count": exported_files_count,
        "exported_records_count": exported_records_count,
        "converted_photos_count": converted_photos_count,
        "vcf_path": vcf_path,
        "ics_path": ics_path,
        "chat_transcript_path": chat_transcript_path,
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
  .stats {{ display: flex; flex-wrap: wrap; gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: #1e293b; padding: 1rem 1.4rem; border-radius: 10px; border: 1px solid #334155; }}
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
    <div class="card"><strong>Converted Photos/Thumbs:</strong> {converted_photos_count}</div>
    <div class="card"><strong>Total Bytes Written:</strong> {total_bytes_written}</div>
  </div>
  <table>
    <thead><tr><th>Category</th><th>Origin</th><th>Title</th><th>Path / Recovered Content</th><th>Size</th></tr></thead>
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
        converted_photos_count,
        total_bytes_written,
        manifest_json_path: manifest_json_path.to_string_lossy().to_string(),
        html_report_path: html_report_path.to_string_lossy().to_string(),
        vcf_path,
        ics_path,
        chat_transcript_path,
        errors,
    })
}

fn build_vcard_entry(
    item: &RecoveredItem,
    extra: &BTreeMap<String, String>,
    body_text: &str,
) -> String {
    let first = extra.get("first_name").map(String::as_str).unwrap_or("");
    let last = extra.get("last_name").map(String::as_str).unwrap_or("");
    let org = extra.get("organization").map(String::as_str).unwrap_or("");
    let fn_name = if !first.is_empty() || !last.is_empty() {
        format!("{first} {last}").trim().to_string()
    } else {
        item.title.clone()
    };

    let mut lines = vec![
        "BEGIN:VCARD".to_string(),
        "VERSION:3.0".to_string(),
        format!("N:{last};{first};;;"),
        format!("FN:{fn_name}"),
    ];
    if !org.is_empty() {
        lines.push(format!("ORG:{org}"));
    }
    let mut added_tel = false;
    if let Some(phones) = extra.get("phones") {
        for ph in phones.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("TEL;TYPE=CELL:{ph}"));
            added_tel = true;
        }
    }
    if let Some(emails) = extra.get("emails") {
        for em in emails.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("EMAIL;TYPE=INTERNET:{em}"));
        }
    }
    if !added_tel && !body_text.is_empty() {
        // Fallback token scan for phone numbers on WAL/freelist carved contacts
        for tok in body_text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let digits = tok.chars().filter(|c| c.is_ascii_digit()).count();
            if digits >= 7 && (tok.starts_with('+') || digits >= 8) {
                lines.push(format!("TEL;TYPE=CELL:{tok}"));
            }
        }
    }
    lines.push("END:VCARD".to_string());
    lines.join("\r\n")
}

fn format_ics_utc(unix_ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(unix_ts, 0)
        .unwrap_or_else(Utc::now)
        .format("%Y%m%dT%H%M%SZ")
        .to_string()
}

fn build_ics_event(
    item: &RecoveredItem,
    extra: &BTreeMap<String, String>,
    body_text: &str,
) -> String {
    let summary = extra
        .get("summary")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&item.title);
    let desc = extra
        .get("description")
        .map(String::as_str)
        .unwrap_or(body_text);
    let loc = extra.get("location").map(String::as_str).unwrap_or("");
    let start_ts = extra
        .get("start_unix")
        .and_then(|s| s.parse::<i64>().ok())
        .or(item.timestamp)
        .unwrap_or_else(|| Utc::now().timestamp());
    let end_ts = extra
        .get("end_unix")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(start_ts + 3600);

    let mut lines = vec![
        "BEGIN:VEVENT".to_string(),
        format!("UID:{}@recophone", item.id.replace(':', "-")),
        format!("DTSTAMP:{}", format_ics_utc(Utc::now().timestamp())),
        format!("DTSTART:{}", format_ics_utc(start_ts)),
        format!("DTEND:{}", format_ics_utc(end_ts)),
        format!("SUMMARY:{}", summary.replace('\n', "\\n")),
        format!("DESCRIPTION:{}", desc.replace('\n', "\\n")),
    ];
    if !loc.is_empty() {
        lines.push(format!("LOCATION:{}", loc.replace('\n', "\\n")));
    }
    lines.push("END:VEVENT".to_string());
    lines.join("\r\n")
}

fn build_chat_transcript_html(threads: &mut BTreeMap<String, Vec<&RecoveredItem>>) -> String {
    let mut sections = String::new();
    for (thread, msgs) in threads.iter_mut() {
        msgs.sort_by_key(|m| m.timestamp.unwrap_or(0));
        sections.push_str(&format!(
            "<section class=\"thread\"><h2>{}</h2><div class=\"bubbles\">\n",
            html_escape(thread)
        ));
        for m in msgs.iter() {
            let (sender, body) = match &m.payload {
                RecoveredPayload::StructuredRecord {
                    sender_or_author,
                    body_text,
                    ..
                } => (sender_or_author.as_deref().unwrap_or(""), body_text.as_str()),
                _ => continue,
            };
            let is_me = sender.eq_ignore_ascii_case("me");
            let side = if is_me { "me" } else { "them" };
            let ts_str = m
                .timestamp
                .and_then(|t| DateTime::<Utc>::from_timestamp(t, 0))
                .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "Unknown time".into());
            let badge = if m.is_deleted_or_recovered {
                format!(
                    " <span class=\"del-badge\">{}</span>",
                    html_escape(m.origin.badge_label())
                )
            } else {
                String::new()
            };
            sections.push_str(&format!(
                "<div class=\"bubble {side}\"><div class=\"meta\">{}{}{badge}</div><div class=\"text\">{}</div></div>\n",
                html_escape(if sender.is_empty() { "Contact" } else { sender }),
                format!(" • {ts_str}"),
                html_escape(body)
            ));
        }
        sections.push_str("</div></section>\n");
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>RecoPhone Chat Transcript</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1222; color: #e2e8f0; margin: 2rem; }}
  h1 {{ color: #38bdf8; margin-bottom: 1.5rem; }}
  .thread {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 14px; padding: 1.2rem; margin-bottom: 1.5rem; }}
  .thread h2 {{ font-size: 1.05rem; color: #7dd3fc; border-bottom: 1px solid #1e293b; padding-bottom: 0.6rem; margin-bottom: 1rem; }}
  .bubbles {{ display: flex; flex-direction: column; gap: 0.65rem; }}
  .bubble {{ max-width: 72%; padding: 0.7rem 0.95rem; border-radius: 14px; font-size: 0.9rem; line-height: 1.45; }}
  .bubble.me {{ align-self: flex-end; background: #0284c7; color: #fff; border-bottom-right-radius: 4px; }}
  .bubble.them {{ align-self: flex-start; background: #1e293b; color: #f1f5f9; border-bottom-left-radius: 4px; }}
  .meta {{ font-size: 0.72rem; opacity: 0.8; margin-bottom: 0.25rem; }}
  .text {{ white-space: pre-wrap; word-break: break-word; }}
  .del-badge {{ background: #e11d48; color: #fff; padding: 0.1rem 0.45rem; border-radius: 999px; font-size: 0.66rem; font-weight: 700; margin-left: 0.35rem; }}
</style>
</head>
<body>
  <h1>RecoPhone — Recovered Chat Transcript</h1>
  {sections}
</body>
</html>"#
    )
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
