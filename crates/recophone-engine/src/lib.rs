//! Unified RecoPhone Forensic Orchestrator & Safe Export Engine.
//!
//! Combines Live USB / AFC Snapshots, Historical PC Backup Diffing, `.zip` & Magic-Byte File Carving,
//! Thumbnail Salvaging, and Raw SQLite WAL/Freelist Deleted-Record Carving into one searchable catalog.

pub mod updater;

pub use updater::{
    GITHUB_RELEASES_PAGE, StagedUpdate, check_for_github_update, check_for_github_update_for_mode,
    current_app_version, download_and_stage_update, is_newer_version, is_portable_installation,
    open_release_url_in_browser, spawn_update_installer_helper,
};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use recophone_carver_files::{
    decode_ithmb_frames_as_png, extract_embedded_jpeg_from_heic, extract_zip_member_bytes,
    load_cached_unlocked_keybag, read_recovered_blob_bytes, render_ithmb_contact_sheet_png,
    scan_vault_files,
};
use recophone_manifest::{LoadedVaultVfs, index_vault_readonly};
use recophone_sqlite_carver::scan_vault_sqlite_databases;
use recophone_types::{
    DataCategory, DiscoveredVault, ExportFolderMode, ExportReport, ProgressEvent, RecoveredItem,
    RecoveredPayload, RecoveryOrigin, ScanCatalog, ScanSummary, VaultSourceKind,
};
use recophone_vault_diff::{diff_missing_entries, discover_local_vaults, inspect_vault_metadata};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::Instant;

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
    #[serde(default)]
    pub folder_mode: ExportFolderMode,
    #[serde(skip)]
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            password: None,
            convert_heic_to_jpg: true,
            folder_mode: ExportFolderMode::ByTypeThenSource,
            cancel_flag: None,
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
struct ThreadWicContext {
    factory: Option<windows::Win32::Graphics::Imaging::IWICImagingFactory>,
    did_init: bool,
}

#[cfg(target_os = "windows")]
impl Drop for ThreadWicContext {
    fn drop(&mut self) {
        // Release COM interface pointer before uninitializing COM on this thread
        self.factory.take();
        if self.did_init {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

#[cfg(target_os = "windows")]
thread_local! {
    static THREAD_WIC: std::cell::RefCell<Option<ThreadWicContext>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "windows")]
fn with_thread_wic_factory<R>(
    f: impl FnOnce(&windows::Win32::Graphics::Imaging::IWICImagingFactory) -> Option<R>,
) -> Option<R> {
    use windows::Win32::Graphics::Imaging::{CLSID_WICImagingFactory, IWICImagingFactory};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    };

    THREAD_WIC.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.is_none() {
            unsafe {
                let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
                let did_init = hr.is_ok();
                let factory: Option<IWICImagingFactory> =
                    CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok();
                *borrow = Some(ThreadWicContext { factory, did_init });
            }
        }
        let factory = borrow.as_ref().and_then(|ctx| ctx.factory.as_ref())?;
        f(factory)
    })
}

#[cfg(target_os = "windows")]
fn wic_encode_converter_to_file(
    factory: &windows::Win32::Graphics::Imaging::IWICImagingFactory,
    converter: &windows::Win32::Graphics::Imaging::IWICFormatConverter,
    dst_jpg: &Path,
) -> bool {
    use windows::Win32::Graphics::Imaging::{GUID_ContainerFormatJpeg, WICBitmapEncoderNoCache};
    use windows::core::HSTRING;

    unsafe {
        let dst_hstr = HSTRING::from(dst_jpg.to_string_lossy().as_ref());
        let Ok(out_stream) = factory.CreateStream() else {
            return false;
        };
        // GENERIC_WRITE = 0x4000_0000
        if out_stream
            .InitializeFromFilename(&dst_hstr, 0x4000_0000)
            .is_err()
        {
            return false;
        }

        let ok = (|| -> Option<()> {
            let encoder = factory
                .CreateEncoder(&GUID_ContainerFormatJpeg, std::ptr::null())
                .ok()?;
            encoder
                .Initialize(&out_stream, WICBitmapEncoderNoCache)
                .ok()?;

            let mut frame_encode = None;
            encoder
                .CreateNewFrame(&mut frame_encode, std::ptr::null_mut())
                .ok()?;
            let frame_encode = frame_encode?;
            frame_encode.Initialize(None).ok()?;
            frame_encode
                .WriteSource(converter, std::ptr::null())
                .ok()?;
            frame_encode.Commit().ok()?;
            encoder.Commit().ok()?;
            Some(())
        })()
        .is_some();

        drop(out_stream);
        if !ok {
            let _ = std::fs::remove_file(dst_jpg);
        }
        ok
    }
}

#[cfg(target_os = "windows")]
fn wic_heic_file_to_jpeg_file(src_heic: &Path, dst_jpg: &Path) -> bool {
    use windows::Win32::Graphics::Imaging::{
        GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, WICBitmapPaletteTypeCustom,
        WICDecodeMetadataCacheOnLoad,
    };
    use windows::core::HSTRING;

    with_thread_wic_factory(|factory| unsafe {
        let src_hstr = HSTRING::from(src_heic.to_string_lossy().as_ref());
        let in_stream = factory.CreateStream().ok()?;
        // GENERIC_READ = 0x8000_0000
        in_stream
            .InitializeFromFilename(&src_hstr, 0x8000_0000)
            .ok()?;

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

        if wic_encode_converter_to_file(factory, &converter, dst_jpg) {
            Some(())
        } else {
            None
        }
    })
    .is_some()
}

#[cfg(target_os = "windows")]
fn wic_heic_bytes_to_jpeg_file(bytes: &[u8], dst_jpg: &Path) -> bool {
    use windows::Win32::Graphics::Imaging::{
        GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, WICBitmapPaletteTypeCustom,
        WICDecodeMetadataCacheOnLoad,
    };

    with_thread_wic_factory(|factory| unsafe {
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

        if wic_encode_converter_to_file(factory, &converter, dst_jpg) {
            Some(())
        } else {
            None
        }
    })
    .is_some()
}

#[cfg(target_os = "windows")]
fn wic_heic_to_jpeg_windows(bytes: &[u8]) -> Option<Vec<u8>> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp_jpg = std::env::temp_dir().join(format!(
        "recophone_heic_prev_{}_{}.jpg",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if wic_heic_bytes_to_jpeg_file(bytes, &tmp_jpg) {
        let jpg_bytes = std::fs::read(&tmp_jpg).ok();
        let _ = std::fs::remove_file(&tmp_jpg);
        jpg_bytes
    } else {
        None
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

/// Safely exports all selected `RecoveredItem`s into `destination_dir`, organized into clean
/// media and per-app subfolders, generating `recovery_manifest.json` (with SHA-256 hashes),
/// `recovery_report.html`, and (when present) `Contacts_Recovered.vcf`, `Calendar_Recovered.ics`,
/// and `Chats_Transcript.html`.
pub fn export_recovered_items(
    items: &[RecoveredItem],
    destination_dir: &Path,
    password: Option<&str>,
) -> Result<ExportReport> {
    let opts = ExportOptions {
        password: password.map(String::from),
        ..Default::default()
    };
    export_recovered_items_with_options(items, destination_dir, &opts)
}

pub fn export_recovered_items_with_options(
    items: &[RecoveredItem],
    destination_dir: &Path,
    opts: &ExportOptions,
) -> Result<ExportReport> {
    export_recovered_items_with_progress(items, destination_dir, opts, Arc::new(|_| {}))
}

fn check_export_cancelled(flag: Option<&Arc<AtomicBool>>) -> Result<()> {
    if flag.map(|f| f.load(Ordering::Relaxed)).unwrap_or(false) {
        bail!("Export cancelled by user.");
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum SourceGroupKind {
    CameraRoll(&'static str),
    SystemFeature(&'static str),
    App(String),
}

fn media_type_folder_name(category: DataCategory) -> &'static str {
    match category {
        DataCategory::Photo => "Images",
        DataCategory::Video => "Videos",
        DataCategory::AudioAndVoiceMemo => "Audio",
        DataCategory::ZipAndArchive => "Archives (ZIP)",
        DataCategory::Document => "Documents",
        DataCategory::SafariAndWeb => "Downloads",
        DataCategory::Message | DataCategory::WhatsAppAndChat => "Chat Media",
        DataCategory::Note => "Notes Media",
        DataCategory::ContactAndCall => "Contacts & Calls",
        DataCategory::OtherFile => "Other Files",
    }
}

fn classify_item_source_group(item: &RecoveredItem) -> SourceGroupKind {
    let raw_domain = item.domain.trim();
    let ld = raw_domain.to_ascii_lowercase();
    let lp = item.original_path.to_ascii_lowercase();
    let is_thumb = item.origin == RecoveryOrigin::ThumbnailDerivative
        || lp.contains("thumbnails/")
        || lp.ends_with(".ithmb");
    let is_trash = item.origin == RecoveryOrigin::SoftDeletedTrash
        || lp.contains("/.trash/")
        || lp.starts_with(".trash/");

    // 1. Files App ("On My iPhone") & iCloud Drive
    if ld.contains("fileprovider.localstorage")
        || ld.contains("com.apple.documentsapp")
        || lp.starts_with("file provider storage/")
        || lp.contains("/file provider storage/")
    {
        return if is_trash {
            SourceGroupKind::SystemFeature("Files - On My iPhone (Deleted)")
        } else {
            SourceGroupKind::SystemFeature("Files (On My iPhone)")
        };
    }
    if ld.contains("com.apple.clouddocs") || ld.contains("iclouddrive") {
        return SourceGroupKind::SystemFeature("iCloud Drive");
    }

    // 2. App domains (`AppDomain-*`, `AppDomainGroup-*`, `AppDomainPlugin-*`)
    if let Some(bundle_raw) = strip_ios_app_domain_prefix(raw_domain) {
        let bl = bundle_raw.to_ascii_lowercase();
        if bl.contains("mobileslideshow") || bl.contains("photos") && bl.starts_with("com.apple.") {
            return if is_thumb {
                SourceGroupKind::CameraRoll("Thumbnails")
            } else if item.is_deleted_or_recovered {
                SourceGroupKind::CameraRoll("Camera Roll (Deleted)")
            } else {
                SourceGroupKind::CameraRoll("Camera Roll")
            };
        }
        if bl.contains("mobilesms") {
            return SourceGroupKind::SystemFeature("Messages (iMessage & SMS)");
        }
        if bl.contains("voicememos") {
            return SourceGroupKind::SystemFeature("Voice Memos");
        }
        if bl.contains("quicklook") {
            return SourceGroupKind::CameraRoll("Thumbnails");
        }

        let app_name = friendly_app_folder_from_bundle(bundle_raw);
        return SourceGroupKind::App(app_name);
    }

    // 3. Camera Roll
    if raw_domain == "CameraRollDomain" {
        return if is_thumb {
            SourceGroupKind::CameraRoll("Thumbnails")
        } else if item.is_deleted_or_recovered {
            SourceGroupKind::CameraRoll("Camera Roll (Deleted)")
        } else {
            SourceGroupKind::CameraRoll("Camera Roll")
        };
    }

    // 4. MediaDomain & AfcTriageDomain
    if raw_domain == "MediaDomain" || raw_domain == "AfcTriageDomain" {
        if lp.contains("sms/attachments/") {
            return SourceGroupKind::SystemFeature("Messages (iMessage & SMS)");
        }
        if lp.starts_with("recordings/") || lp.contains("/recordings/") {
            return SourceGroupKind::SystemFeature("Voice Memos");
        }
        if lp.starts_with("downloads/") || lp.contains("/downloads/") {
            return SourceGroupKind::SystemFeature("Downloads");
        }
        if lp.starts_with("books/") || lp.contains("/books/") {
            return SourceGroupKind::App("Apple Books".to_string());
        }
        if is_thumb {
            return SourceGroupKind::CameraRoll("Thumbnails");
        }
        if lp.starts_with("dcim/")
            || lp.contains("/dcim/")
            || lp.starts_with("photodata/")
            || lp.contains("/photodata/")
        {
            return if item.is_deleted_or_recovered {
                SourceGroupKind::CameraRoll("Camera Roll (Deleted)")
            } else {
                SourceGroupKind::CameraRoll("Camera Roll")
            };
        }
        return SourceGroupKind::SystemFeature("iOS Media");
    }

    // 5. HomeDomain
    if raw_domain == "HomeDomain" {
        if lp.contains("library/sms/") {
            return SourceGroupKind::SystemFeature("Messages (iMessage & SMS)");
        }
        if lp.contains("voicemail/") {
            return SourceGroupKind::SystemFeature("Voicemail");
        }
        if lp.contains("notes/") {
            return SourceGroupKind::App("Apple Notes".to_string());
        }
        if lp.contains("safari/") {
            return SourceGroupKind::App("Safari".to_string());
        }
        if lp.contains("mail/") {
            return SourceGroupKind::App("Apple Mail".to_string());
        }
        return SourceGroupKind::SystemFeature("iOS System");
    }

    if is_thumb {
        SourceGroupKind::CameraRoll("Thumbnails")
    } else {
        SourceGroupKind::SystemFeature("iOS System")
    }
}

fn strip_ios_app_domain_prefix(domain: &str) -> Option<&str> {
    for prefix in [
        "AppDomainGroup-",
        "AppDomainPlugin-",
        "AppDomain-",
        "SysSharedContainerDomain-",
        "SysContainerDomain-",
    ] {
        if let Some(rest) = domain.strip_prefix(prefix) {
            let trimmed = rest
                .strip_prefix("group.")
                .or_else(|| rest.strip_prefix("systemgroup."))
                .unwrap_or(rest);
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn friendly_app_folder_from_bundle(bundle: &str) -> String {
    let bl = bundle.to_ascii_lowercase();

    // Known popular iOS & Apple apps -> crisp human-readable folder names
    let known: &[(&str, &str)] = &[
        ("whatsappsmb", "WhatsApp Business"),
        ("whatsapp", "WhatsApp"),
        ("telegra", "Telegram"),
        ("telegram", "Telegram"),
        ("picaboo", "Snapchat"),
        ("snapchat", "Snapchat"),
        ("burbn.instagram", "Instagram"),
        ("instagram", "Instagram"),
        ("zhiliaoapp.musically", "TikTok"),
        ("iphone.ugc.ame", "TikTok"),
        ("tiktok", "TikTok"),
        ("facebook.messenger", "Messenger"),
        ("facebook.orca", "Messenger"),
        ("facebook.facebook", "Facebook"),
        ("atebits.tweetie", "X (Twitter)"),
        ("twitter", "X (Twitter)"),
        ("barcelona", "Threads"),
        ("hammerandchisel.discord", "Discord"),
        ("discord", "Discord"),
        ("whispersystems.signal", "Signal"),
        ("mobilesafari", "Safari"),
        ("safariviewservice", "Safari"),
        ("google.chrome", "Chrome"),
        ("mozilla.ios.firefox", "Firefox"),
        ("brave.ios", "Brave"),
        ("microsoft.msedge", "Edge"),
        ("duckduckgo", "DuckDuckGo"),
        ("opera", "Opera"),
        ("google.gmail", "Gmail"),
        ("google.drive", "Google Drive"),
        ("google.photos", "Google Photos"),
        ("google.maps", "Google Maps"),
        ("google.ios.youtube", "YouTube"),
        ("localsend", "LocalSend"),
        ("videolan.vlc", "VLC"),
        ("jellyfin", "Jellyfin"),
        ("streamyfin", "Streamyfin"),
        ("readdledocs", "Documents by Readdle"),
        ("izip", "iZip"),
        ("lvoverseas", "CapCut"),
        ("capcut", "CapCut"),
        ("canva", "Canva"),
        ("lightroom", "Lightroom"),
        ("photoshop", "Photoshop"),
        ("goodnotes", "GoodNotes"),
        ("notability", "Notability"),
        ("procreate", "Procreate"),
        ("getdropbox.dropbox", "Dropbox"),
        ("skydrive", "OneDrive"),
        ("onedrive", "OneDrive"),
        ("office.word", "Microsoft Word"),
        ("office.excel", "Microsoft Excel"),
        ("office.powerpoint", "Microsoft PowerPoint"),
        ("microsoft.lync", "Microsoft Teams"),
        ("microsoft.teams", "Microsoft Teams"),
        ("microsoft.office.outlook", "Outlook"),
        ("tinyspeck.chatlyio", "Slack"),
        ("zoom.videomeetings", "Zoom"),
        ("spotify", "Spotify"),
        ("soundcloud", "SoundCloud"),
        ("netflix", "Netflix"),
        ("twitch", "Twitch"),
        ("reddit", "Reddit"),
        ("pinterest", "Pinterest"),
        ("linkedin", "LinkedIn"),
        ("openai.chat", "ChatGPT"),
        ("anthropic.claude", "Claude"),
        ("naver.line", "LINE"),
        ("wechat", "WeChat"),
        ("xin", "WeChat"),
        ("viber", "Viber"),
        ("skype", "Skype"),
        ("com.apple.notes", "Apple Notes"),
        ("mobilenotes", "Apple Notes"),
        ("mobilemail", "Apple Mail"),
        ("ibooks", "Apple Books"),
        ("podcasts", "Apple Podcasts"),
        ("shortcuts", "Apple Shortcuts"),
        ("com.apple.pages", "Apple Pages"),
        ("com.apple.numbers", "Apple Numbers"),
        ("com.apple.keynote", "Apple Keynote"),
        ("imovie", "iMovie"),
        ("garageband", "GarageBand"),
        ("adobe-reader", "Adobe Acrobat"),
        ("acrobat", "Adobe Acrobat"),
    ];

    for &(needle, friendly) in known {
        if bl.contains(needle) {
            return friendly.to_string();
        }
    }

    if bl.starts_with("com.apple.") {
        let tail = bundle.strip_prefix("com.apple.").unwrap_or(bundle);
        let seg = tail.split('.').next().unwrap_or("System");
        return sanitize_folder_component(&format!("Apple {}", humanize_bundle_token(seg)));
    }

    // Generic third-party bundle ID humanizer (e.g. `com.notion.ios` -> `Notion`, `com.acme.ScannerPro` -> `ScannerPro`)
    let mut parts: Vec<&str> = bundle.split('.').filter(|s| !s.is_empty()).collect();

    const EXT_SUFFIXES: &[&str] = &[
        "shareextension",
        "notificationservice",
        "notificationcontent",
        "widgetextension",
        "widget",
        "intentsextension",
        "intents",
        "fileproviderextension",
        "fileprovider",
        "broadcastupload",
        "broadcast",
        "todayextension",
        "watchkitextension",
        "watchkitapp",
        "stickers",
        "imessage",
        "shared",
        "common",
        "extension",
    ];
    while parts.len() > 2 {
        let last_lower = parts.last().unwrap().to_ascii_lowercase();
        if EXT_SUFFIXES.contains(&last_lower.as_str()) {
            parts.pop();
        } else {
            break;
        }
    }

    const TLDS: &[&str] = &[
        "com", "org", "net", "io", "app", "me", "co", "tv", "de", "uk", "jp", "ru", "cn", "fr",
        "ca", "au", "sa", "ae", "us", "edu", "gov", "dev", "ai", "xyz", "gg", "in", "br",
    ];
    if parts.len() > 1 && TLDS.contains(&parts[0].to_ascii_lowercase().as_str()) {
        parts.remove(0);
    }

    const GENERIC_TAILS: &[&str] = &[
        "ios", "iphone", "ipad", "mobile", "app", "client", "release", "prod", "production",
        "official",
    ];
    while parts.len() > 1
        && GENERIC_TAILS.contains(&parts.last().unwrap().to_ascii_lowercase().as_str())
    {
        parts.pop();
    }

    let chosen = parts.last().copied().unwrap_or(bundle);
    let friendly = humanize_bundle_token(chosen);
    sanitize_folder_component(&friendly)
}

fn humanize_bundle_token(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c: char| !c.is_alphanumeric());
    if trimmed.is_empty() {
        return "App".to_string();
    }
    let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    if has_upper {
        trimmed.to_string()
    } else {
        let mut chars = trimmed.chars();
        match chars.next() {
            Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            None => "App".to_string(),
        }
    }
}

fn sanitize_folder_component(name: &str) -> String {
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
        "Other".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Computes the relative subfolder inside `destination_dir` for a recovered file item,
/// separating `Images`, `Videos`, `Audio`, `Archives (ZIP)`, and `Documents` and isolating
/// every app into its own named app folder.
pub fn resolve_export_subfolder(item: &RecoveredItem, mode: ExportFolderMode) -> PathBuf {
    let media_dir = media_type_folder_name(item.category);
    let source = classify_item_source_group(item);

    match mode {
        ExportFolderMode::ByTypeThenSource => match source {
            SourceGroupKind::CameraRoll(sub) => PathBuf::from(media_dir).join(sub),
            SourceGroupKind::SystemFeature(feat) => PathBuf::from(media_dir).join(feat),
            SourceGroupKind::App(app_name) => {
                PathBuf::from(media_dir).join("Apps").join(app_name)
            }
        },
        ExportFolderMode::BySourceThenType => match source {
            SourceGroupKind::CameraRoll("Thumbnails") => {
                PathBuf::from("Camera Roll").join("Thumbnails")
            }
            SourceGroupKind::CameraRoll("Camera Roll (Deleted)") => {
                PathBuf::from("Camera Roll").join(format!("{media_dir} (Deleted)"))
            }
            SourceGroupKind::CameraRoll(_) => PathBuf::from("Camera Roll").join(media_dir),
            SourceGroupKind::SystemFeature(feat) => PathBuf::from(feat).join(media_dir),
            SourceGroupKind::App(app_name) => {
                PathBuf::from("Apps").join(app_name).join(media_dir)
            }
        },
    }
}

struct PathAllocator {
    seeded_dirs: HashSet<PathBuf>,
    taken_lower: HashSet<String>,
    next_suffix: HashMap<(PathBuf, String, Option<String>), usize>,
}

impl PathAllocator {
    fn new() -> Self {
        Self {
            seeded_dirs: HashSet::new(),
            taken_lower: HashSet::new(),
            next_suffix: HashMap::new(),
        }
    }

    fn seed_dir_if_needed(&mut self, dir: &Path) {
        if self.seeded_dirs.insert(dir.to_path_buf()) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    self.taken_lower
                        .insert(entry.path().to_string_lossy().to_lowercase());
                }
            }
        }
    }

    fn reserve(&mut self, dir: &Path, filename: &str) -> PathBuf {
        self.seed_dir_if_needed(dir);
        let candidate = dir.join(filename);
        let cand_key = candidate.to_string_lossy().to_lowercase();
        if self.taken_lower.insert(cand_key) {
            return candidate;
        }

        let (stem, ext) = filename
            .rsplit_once('.')
            .map(|(s, e)| (s.to_string(), Some(e.to_string())))
            .unwrap_or_else(|| (filename.to_string(), None));

        let counter = self
            .next_suffix
            .entry((dir.to_path_buf(), stem.clone(), ext.clone()))
            .or_insert(1);

        loop {
            let n = *counter;
            *counter += 1;
            let next_name = match &ext {
                Some(e) => format!("{stem}_{n}.{e}"),
                None => format!("{stem}_{n}"),
            };
            let p = dir.join(next_name);
            if self.taken_lower.insert(p.to_string_lossy().to_lowercase()) {
                return p;
            }
        }
    }
}

fn stream_copy_and_sha256(
    src: &Path,
    dst: &Path,
    buf: &mut [u8],
    cancel_flag: Option<&AtomicBool>,
    on_chunk: &dyn Fn(u64),
) -> Result<(u64, String)> {
    let mut reader = std::fs::File::open(src)
        .with_context(|| format!("Failed to open blob file {}", src.display()))?;
    let out_file = std::fs::File::create(dst)
        .with_context(|| format!("Failed to create output file {}", dst.display()))?;
    let mut writer = BufWriter::with_capacity(buf.len(), out_file);
    let mut hasher = Sha256::new();
    let mut total_written = 0u64;

    loop {
        if cancel_flag.map(|f| f.load(Ordering::Relaxed)).unwrap_or(false) {
            drop(writer);
            let _ = std::fs::remove_file(dst);
            bail!("Export cancelled by user.");
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Err(e) = writer.write_all(&buf[..n]) {
            drop(writer);
            let _ = std::fs::remove_file(dst);
            return Err(e.into());
        }
        total_written += n as u64;
        on_chunk(n as u64);
    }

    writer.flush()?;
    Ok((total_written, hex::encode(hasher.finalize())))
}

fn sha256_file_on_disk(path: &Path, buf: &mut [u8]) -> Result<(u64, String)> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut len = 0u64;
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    Ok((len, hex::encode(hasher.finalize())))
}

fn format_human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

struct PlannedFileJob<'a> {
    order_idx: usize,
    item: &'a RecoveredItem,
    rel_subfolder: PathBuf,
    target_dir: PathBuf,
    safe_name: String,
    primary_out_path: PathBuf,
    want_heic_jpg: bool,
    want_ithmb_unpack: bool,
}

enum FileJobResult {
    Success {
        order_idx: usize,
        manifest_entry: serde_json::Value,
        html_row: String,
        bytes_written: u64,
        converted_count: usize,
    },
    Error {
        error_msg: String,
    },
    Cancelled,
}

/// High-throughput multi-threaded exporter with streaming progress events, instant cancellation,
/// per-vault `BackupKeyBag` caching, zero-allocation streaming file copies, thread-local direct WIC
/// `.HEIC -> .JPG` conversion, and smart per-app `Images` / `Videos` folder hierarchy.
pub fn export_recovered_items_with_progress(
    items: &[RecoveredItem],
    destination_dir: &Path,
    opts: &ExportOptions,
    on_progress: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Result<ExportReport> {
    check_export_cancelled(opts.cancel_flag.as_ref())?;

    std::fs::create_dir_all(destination_dir).with_context(|| {
        format!(
            "Failed to create export folder {}",
            destination_dir.display()
        )
    })?;

    let total_items = items.len();
    let total_source_bytes: u64 = items
        .iter()
        .filter(|i| matches!(i.payload, RecoveredPayload::FileBlob { .. }))
        .map(|i| i.size_bytes)
        .sum();

    (on_progress)(ProgressEvent {
        phase: "export".into(),
        current_item: None,
        items_done: 0,
        bytes_done: 0,
        bytes_total: total_source_bytes,
        overall_percent: 0.5,
        message: format!(
            "Preparing export of {} items ({}) into organized folders...",
            total_items,
            format_human_bytes(total_source_bytes)
        ),
    });

    let password = opts.password.as_deref();

    // 1. Pre-warm unlocked BackupKeyBag once per unique encrypted vault so worker threads never repeat PBKDF2
    let mut encrypted_vaults: Vec<&str> = Vec::new();
    for item in items {
        if let RecoveredPayload::FileBlob {
            vault_path,
            is_encrypted: true,
            ..
        } = &item.payload
        {
            if !encrypted_vaults.contains(&vault_path.as_str()) {
                encrypted_vaults.push(vault_path.as_str());
            }
        }
    }
    for (vi, vpath) in encrypted_vaults.iter().enumerate() {
        check_export_cancelled(opts.cancel_flag.as_ref())?;
        (on_progress)(ProgressEvent {
            phase: "export".into(),
            current_item: Some((*vpath).to_string()),
            items_done: 0,
            bytes_done: 0,
            bytes_total: total_source_bytes,
            overall_percent: 1.0,
            message: format!(
                "Unlocking encrypted backup keybag ({}/{})...",
                vi + 1,
                encrypted_vaults.len()
            ),
        });
        // Best-effort pre-warm; if password is missing/invalid, individual items record clean error messages
        let _ = load_cached_unlocked_keybag(Path::new(vpath), password);
    }

    // 2. Partition StructuredRecord items & pre-plan FileBlob output folders + O(1) collision-free filenames
    let mut exported_records_count = 0usize;
    let mut ordered_manifest: Vec<Option<serde_json::Value>> = vec![None; total_items];
    let mut ordered_html_rows: Vec<Option<String>> = vec![None; total_items];

    let mut contact_vcards: Vec<String> = Vec::new();
    let mut calendar_events: Vec<String> = Vec::new();
    let mut chat_threads: BTreeMap<String, Vec<&RecoveredItem>> = BTreeMap::new();

    let mut allocator = PathAllocator::new();
    let mut dirs_to_create: HashSet<PathBuf> = HashSet::new();
    let mut file_jobs: Vec<PlannedFileJob<'_>> = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        match &item.payload {
            RecoveredPayload::FileBlob { mime_type, .. } => {
                let rel_subfolder = resolve_export_subfolder(item, opts.folder_mode);
                let target_dir = destination_dir.join(&rel_subfolder);
                dirs_to_create.insert(target_dir.clone());

                let lp = item.original_path.to_ascii_lowercase();
                let safe_name = sanitize_filename(&item.title, idx);
                let is_heic =
                    mime_type == "image/heic" || lp.ends_with(".heic") || lp.ends_with(".heif");
                let want_heic_jpg = opts.convert_heic_to_jpg && is_heic;
                let want_ithmb_unpack = opts.convert_heic_to_jpg
                    && (mime_type == "application/x-apple-ithmb" || lp.ends_with(".ithmb"));

                let desired_name = if want_heic_jpg {
                    let stem = safe_name
                        .rsplit_once('.')
                        .map(|(s, _)| s)
                        .unwrap_or(&safe_name);
                    format!("{stem}.jpg")
                } else {
                    safe_name.clone()
                };

                let primary_out_path = allocator.reserve(&target_dir, &desired_name);
                file_jobs.push(PlannedFileJob {
                    order_idx: idx,
                    item,
                    rel_subfolder,
                    target_dir,
                    safe_name,
                    primary_out_path,
                    want_heic_jpg,
                    want_ithmb_unpack,
                });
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
                ordered_manifest[idx] = Some(serde_json::json!({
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
                ordered_html_rows[idx] = Some(format!(
                    "<tr><td>{}</td><td>Database Record</td><td>{}</td><td>{}</td><td>{}</td><td>Record</td></tr>\n",
                    html_escape(item.category.label()),
                    html_escape(item.origin.badge_label()),
                    html_escape(&item.title),
                    html_escape(body_text),
                ));

                if table_or_source == "ABPerson"
                    || db_path.to_ascii_lowercase().ends_with("addressbook.sqlitedb")
                {
                    contact_vcards.push(build_vcard_entry(item, extra_fields, body_text));
                }

                if table_or_source == "CalendarItem" {
                    calendar_events.push(build_ics_event(item, extra_fields, body_text));
                }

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

    // Create each unique export subfolder once upfront
    for dir in &dirs_to_create {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create export subfolder {}", dir.display()))?;
    }

    // 3. Execute parallel worker pool for all FileBlob items
    let allocator_mutex = Mutex::new(allocator);
    let started_at = Instant::now();
    let items_done_atomic = AtomicU64::new(exported_records_count as u64);
    let source_bytes_done_atomic = AtomicU64::new(0);
    let disk_bytes_written_atomic = AtomicU64::new(0);
    let last_emit_ms = AtomicU64::new(0);

    let emit_live_progress = |current_rel: &str, force: bool| {
        let elapsed_ms = started_at.elapsed().as_millis() as u64;
        if !force {
            let prev = last_emit_ms.load(Ordering::Relaxed);
            if elapsed_ms.saturating_sub(prev) < 60 {
                return;
            }
            if last_emit_ms
                .compare_exchange(prev, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        } else {
            last_emit_ms.store(elapsed_ms, Ordering::Relaxed);
        }

        let done_cnt = items_done_atomic.load(Ordering::Relaxed);
        let src_done = source_bytes_done_atomic.load(Ordering::Relaxed);
        let written = disk_bytes_written_atomic.load(Ordering::Relaxed);

        let item_ratio = if total_items > 0 {
            (done_cnt as f64 / total_items as f64).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let pct = if total_source_bytes > 0 {
            let byte_ratio = (src_done as f64 / total_source_bytes as f64).clamp(0.0, 1.0);
            (1.5 + (0.65 * byte_ratio + 0.35 * item_ratio) * 95.0).min(96.5)
        } else {
            (1.5 + item_ratio * 95.0).min(96.5)
        };

        let secs = started_at.elapsed().as_secs_f64();
        let speed_suffix = if secs >= 0.25 && written > 0 {
            let mb_s = (written as f64 / (1024.0 * 1024.0)) / secs;
            format!(" ({mb_s:.1} MB/s)")
        } else {
            String::new()
        };

        (on_progress)(ProgressEvent {
            phase: "export".into(),
            current_item: Some(current_rel.to_string()),
            items_done: done_cnt,
            bytes_done: written,
            bytes_total: total_source_bytes,
            overall_percent: pct,
            message: format!(
                "Exporting {}/{} items • {} written{} — {}",
                done_cnt,
                total_items,
                format_human_bytes(written),
                speed_suffix,
                current_rel
            ),
        });
    };

    let mut exported_files_count = 0usize;
    let mut converted_photos_count = 0usize;
    let mut total_bytes_written = 0u64;
    let mut errors: Vec<String> = Vec::new();

    if !file_jobs.is_empty() {
        let max_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
            .min(file_jobs.len());

        let job_cursor = AtomicUsize::new(0);
        let cancel_ref = opts.cancel_flag.as_deref();

        let thread_batches: Vec<Vec<FileJobResult>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(max_threads);
            for _ in 0..max_threads {
                handles.push(s.spawn(|| {
                    let mut chunk_buf = vec![0u8; 1024 * 1024]; // 1 MiB reusable stream buffer per worker
                    let mut local_results = Vec::new();

                    loop {
                        if cancel_ref.map(|f| f.load(Ordering::Relaxed)).unwrap_or(false) {
                            local_results.push(FileJobResult::Cancelled);
                            break;
                        }
                        let j_idx = job_cursor.fetch_add(1, Ordering::Relaxed);
                        if j_idx >= file_jobs.len() {
                            break;
                        }
                        let job = &file_jobs[j_idx];
                        let item = job.item;
                        let rel_folder_display =
                            job.rel_subfolder.to_string_lossy().replace('\\', "/");

                        let RecoveredPayload::FileBlob {
                            blob_path,
                            is_encrypted,
                            ..
                        } = &item.payload
                        else {
                            continue;
                        };

                        let mut converted_here = 0usize;
                        let mut extra_thumb_bytes = 0u64;

                        // Execute optimal transfer / conversion path
                        let write_outcome: Result<(PathBuf, u64, String)> =
                            if !*is_encrypted && !job.want_heic_jpg && !job.want_ithmb_unpack {
                                // Fast Path A: Direct 1 MiB streaming copy + in-flight SHA-256 (0 file-sized RAM allocation!)
                                let progress_label = format!(
                                    "{}/{}",
                                    rel_folder_display,
                                    job.primary_out_path
                                        .file_name()
                                        .unwrap_or_default()
                                        .to_string_lossy()
                                );
                                match stream_copy_and_sha256(
                                    Path::new(blob_path),
                                    &job.primary_out_path,
                                    &mut chunk_buf,
                                    cancel_ref,
                                    &|n| {
                                        source_bytes_done_atomic.fetch_add(n, Ordering::Relaxed);
                                        disk_bytes_written_atomic.fetch_add(n, Ordering::Relaxed);
                                        emit_live_progress(&progress_label, false);
                                    },
                                ) {
                                    Ok((sz, sha)) => {
                                        // Reconcile any difference between manifest size_bytes and actual disk size
                                        if item.size_bytes > sz {
                                            source_bytes_done_atomic
                                                .fetch_add(item.size_bytes - sz, Ordering::Relaxed);
                                        }
                                        Ok((job.primary_out_path.clone(), sz, sha))
                                    }
                                    Err(e) => Err(e),
                                }
                            } else if !*is_encrypted && job.want_heic_jpg {
                                // Fast Path B: Direct WIC file-to-file .HEIC -> .JPG conversion (no %TEMP% round-trip!)
                                #[cfg(target_os = "windows")]
                                let wic_ok = wic_heic_file_to_jpeg_file(
                                    Path::new(blob_path),
                                    &job.primary_out_path,
                                );
                                #[cfg(not(target_os = "windows"))]
                                let wic_ok = false;

                                let res = if wic_ok {
                                    converted_here += 1;
                                    let (sz, sha) =
                                        sha256_file_on_disk(&job.primary_out_path, &mut chunk_buf)
                                            .unwrap_or((0, String::new()));
                                    Ok((job.primary_out_path.clone(), sz, sha))
                                } else {
                                    // Pure-Rust embedded JPEG fallback or raw .HEIC copy
                                    match std::fs::read(blob_path).with_context(|| {
                                        format!("Failed to read blob file {blob_path}")
                                    }) {
                                        Ok(raw_bytes) => {
                                            if let Some(jpg) =
                                                extract_embedded_jpeg_from_heic(&raw_bytes)
                                            {
                                                match std::fs::write(&job.primary_out_path, &jpg) {
                                                    Ok(()) => {
                                                        converted_here += 1;
                                                        let sha = hex::encode(Sha256::digest(&jpg));
                                                        Ok((
                                                            job.primary_out_path.clone(),
                                                            jpg.len() as u64,
                                                            sha,
                                                        ))
                                                    }
                                                    Err(e) => Err(e.into()),
                                                }
                                            } else {
                                                let fallback_path = allocator_mutex
                                                    .lock()
                                                    .map(|mut a| {
                                                        a.reserve(&job.target_dir, &job.safe_name)
                                                    })
                                                    .unwrap_or_else(|_| {
                                                        job.target_dir.join(&job.safe_name)
                                                    });
                                                match std::fs::write(&fallback_path, &raw_bytes) {
                                                    Ok(()) => {
                                                        let sha =
                                                            hex::encode(Sha256::digest(&raw_bytes));
                                                        Ok((
                                                            fallback_path,
                                                            raw_bytes.len() as u64,
                                                            sha,
                                                        ))
                                                    }
                                                    Err(e) => Err(e.into()),
                                                }
                                            }
                                        }
                                        Err(e) => Err(e),
                                    }
                                };
                                source_bytes_done_atomic
                                    .fetch_add(item.size_bytes, Ordering::Relaxed);
                                if let Ok((_, sz, _)) = &res {
                                    disk_bytes_written_atomic.fetch_add(*sz, Ordering::Relaxed);
                                }
                                res
                            } else {
                                // Path C: Encrypted file blob (uses pre-warmed BackupKeyBag cache) or `.ithmb` pack
                                match read_recovered_blob_bytes(item, password) {
                                    Ok(bytes) => {
                                        let main_res: Result<(PathBuf, u64, String)> =
                                            (|| -> Result<(PathBuf, u64, String)> {
                                                if job.want_heic_jpg {
                                                    #[cfg(target_os = "windows")]
                                                    let wic_ok = wic_heic_bytes_to_jpeg_file(
                                                        &bytes,
                                                        &job.primary_out_path,
                                                    );
                                                    #[cfg(not(target_os = "windows"))]
                                                    let wic_ok = false;

                                                    if wic_ok {
                                                        converted_here += 1;
                                                        let (sz, sha) = sha256_file_on_disk(
                                                            &job.primary_out_path,
                                                            &mut chunk_buf,
                                                        )
                                                        .unwrap_or((0, String::new()));
                                                        Ok((job.primary_out_path.clone(), sz, sha))
                                                    } else if let Some(jpg) =
                                                        extract_embedded_jpeg_from_heic(&bytes)
                                                    {
                                                        std::fs::write(&job.primary_out_path, &jpg)?;
                                                        converted_here += 1;
                                                        let sha = hex::encode(Sha256::digest(&jpg));
                                                        Ok((
                                                            job.primary_out_path.clone(),
                                                            jpg.len() as u64,
                                                            sha,
                                                        ))
                                                    } else {
                                                        let fallback_path = allocator_mutex
                                                            .lock()
                                                            .map(|mut a| {
                                                                a.reserve(
                                                                    &job.target_dir,
                                                                    &job.safe_name,
                                                                )
                                                            })
                                                            .unwrap_or_else(|_| {
                                                                job.target_dir.join(&job.safe_name)
                                                            });
                                                        std::fs::write(&fallback_path, &bytes)?;
                                                        let sha =
                                                            hex::encode(Sha256::digest(&bytes));
                                                        Ok((fallback_path, bytes.len() as u64, sha))
                                                    }
                                                } else {
                                                    std::fs::write(&job.primary_out_path, &bytes)?;
                                                    let sha = hex::encode(Sha256::digest(&bytes));
                                                    Ok((
                                                        job.primary_out_path.clone(),
                                                        bytes.len() as u64,
                                                        sha,
                                                    ))
                                                }
                                            })();

                                        if main_res.is_ok() && job.want_ithmb_unpack {
                                            let frames = decode_ithmb_frames_as_png(
                                                &bytes,
                                                &item.original_path,
                                                200,
                                            );
                                            if !frames.is_empty() {
                                                let stem = job
                                                    .safe_name
                                                    .rsplit_once('.')
                                                    .map(|(st, _)| st)
                                                    .unwrap_or(&job.safe_name);
                                                let thumbs_dir = job
                                                    .target_dir
                                                    .join(format!("{stem}_thumbnails"));
                                                if std::fs::create_dir_all(&thumbs_dir).is_ok() {
                                                    for (ti, frame_bytes) in
                                                        frames.iter().enumerate()
                                                    {
                                                        let ext = if frame_bytes
                                                            .starts_with(&[0xFF, 0xD8])
                                                        {
                                                            "jpg"
                                                        } else {
                                                            "png"
                                                        };
                                                        let tpath = thumbs_dir.join(format!(
                                                            "thumb_{:03}.{ext}",
                                                            ti + 1
                                                        ));
                                                        if std::fs::write(&tpath, frame_bytes)
                                                            .is_ok()
                                                        {
                                                            converted_here += 1;
                                                            extra_thumb_bytes +=
                                                                frame_bytes.len() as u64;
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        source_bytes_done_atomic
                                            .fetch_add(item.size_bytes, Ordering::Relaxed);
                                        if let Ok((_, sz, _)) = &main_res {
                                            disk_bytes_written_atomic.fetch_add(
                                                *sz + extra_thumb_bytes,
                                                Ordering::Relaxed,
                                            );
                                        }
                                        main_res
                                    }
                                    Err(e) => {
                                        source_bytes_done_atomic
                                            .fetch_add(item.size_bytes, Ordering::Relaxed);
                                        Err(e)
                                    }
                                }
                            };

                        items_done_atomic.fetch_add(1, Ordering::Relaxed);

                        match write_outcome {
                            Ok((final_path, main_bytes, sha)) => {
                                let final_name = final_path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .to_string();
                                let rel_display = format!("{rel_folder_display}/{final_name}");
                                emit_live_progress(&rel_display, false);

                                let manifest_entry = serde_json::json!({
                                    "id": item.id,
                                    "category": item.category.label(),
                                    "export_folder": rel_folder_display,
                                    "origin": item.origin.badge_label(),
                                    "original_domain": item.domain,
                                    "original_path": item.original_path,
                                    "exported_path": final_path.to_string_lossy(),
                                    "size_bytes": main_bytes,
                                    "sha256": sha,
                                });
                                let html_row = format!(
                                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                                    html_escape(item.category.label()),
                                    html_escape(&rel_folder_display),
                                    html_escape(item.origin.badge_label()),
                                    html_escape(&final_name),
                                    html_escape(&item.original_path),
                                    format_human_bytes(main_bytes),
                                );

                                local_results.push(FileJobResult::Success {
                                    order_idx: job.order_idx,
                                    manifest_entry,
                                    html_row,
                                    bytes_written: main_bytes + extra_thumb_bytes,
                                    converted_count: converted_here,
                                });
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                if msg.contains("cancelled by user") {
                                    local_results.push(FileJobResult::Cancelled);
                                    break;
                                }
                                emit_live_progress(&item.title, false);
                                local_results.push(FileJobResult::Error {
                                    error_msg: format!("Export failed for {}: {e}", item.title),
                                });
                            }
                        }
                    }

                    local_results
                }));
            }

            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });

        let mut saw_cancel = false;
        for batch in thread_batches {
            for res in batch {
                match res {
                    FileJobResult::Success {
                        order_idx,
                        manifest_entry,
                        html_row,
                        bytes_written,
                        converted_count,
                    } => {
                        ordered_manifest[order_idx] = Some(manifest_entry);
                        ordered_html_rows[order_idx] = Some(html_row);
                        exported_files_count += 1;
                        converted_photos_count += converted_count;
                        total_bytes_written += bytes_written;
                    }
                    FileJobResult::Error { error_msg } => {
                        errors.push(error_msg);
                    }
                    FileJobResult::Cancelled => {
                        saw_cancel = true;
                    }
                }
            }
        }

        if saw_cancel {
            check_export_cancelled(opts.cancel_flag.as_ref())?;
            bail!("Export cancelled by user.");
        }
    }

    check_export_cancelled(opts.cancel_flag.as_ref())?;

    (on_progress)(ProgressEvent {
        phase: "export".into(),
        current_item: None,
        items_done: total_items as u64,
        bytes_done: total_bytes_written,
        bytes_total: total_source_bytes,
        overall_percent: 97.5,
        message: "Writing Contacts (.vcf), Calendar (.ics), Chat Transcript, and SHA-256 Manifest..."
            .into(),
    });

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

    let manifest_entries: Vec<serde_json::Value> =
        ordered_manifest.into_iter().flatten().collect();

    // Cap HTML visual table at 2,500 rows so opening a 40,000-photo export report in a browser stays instant
    const MAX_HTML_REPORT_ROWS: usize = 2_500;
    let all_html_rows: Vec<String> = ordered_html_rows.into_iter().flatten().collect();
    let total_html_count = all_html_rows.len();
    let mut html_rows = String::new();
    for row in all_html_rows.iter().take(MAX_HTML_REPORT_ROWS) {
        html_rows.push_str(row);
    }
    let truncated_note = if total_html_count > MAX_HTML_REPORT_ROWS {
        format!(
            "<p style=\"color:#94a3b8;font-size:0.86rem;margin-bottom:1rem;\">Showing first {MAX_HTML_REPORT_ROWS} of {total_html_count} exported items in this HTML preview — full list with SHA-256 hashes is saved in <code>recovery_manifest.json</code>.</p>"
        )
    } else {
        String::new()
    };

    // Write JSON forensic audit manifest
    let manifest_json_path = destination_dir.join("recovery_manifest.json");
    let manifest_doc = serde_json::json!({
        "generated_at": Utc::now().to_rfc3339(),
        "generator": "RecoPhone Pure-Rust Recovery Engine",
        "folder_mode": opts.folder_mode,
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
    <div class="card"><strong>Total Written:</strong> {}</div>
  </div>
  {truncated_note}
  <table>
    <thead><tr><th>Category</th><th>Export Folder</th><th>Origin</th><th>Title</th><th>Original Path / Content</th><th>Size</th></tr></thead>
    <tbody>{html_rows}</tbody>
  </table>
</body>
</html>"#,
        format_human_bytes(total_bytes_written)
    );
    std::fs::write(&html_report_path, html_doc.as_bytes())?;

    (on_progress)(ProgressEvent {
        phase: "completed".into(),
        current_item: None,
        items_done: total_items as u64,
        bytes_done: total_bytes_written,
        bytes_total: total_bytes_written,
        overall_percent: 100.0,
        message: format!(
            "Export complete: {} files + {} records ({}) written to {}",
            exported_files_count,
            exported_records_count,
            format_human_bytes(total_bytes_written),
            destination_dir.display()
        ),
    });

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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub use recophone_vault_diff::discover_local_vaults as list_all_local_vaults;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_blob_item(
        id: &str,
        category: DataCategory,
        origin: RecoveryOrigin,
        domain: &str,
        original_path: &str,
        title: &str,
        blob_path: &Path,
        size_bytes: u64,
    ) -> RecoveredItem {
        RecoveredItem {
            id: id.to_string(),
            category,
            origin,
            is_deleted_or_recovered: origin.is_deleted_or_recovered(),
            confidence: 1.0,
            title: title.to_string(),
            subtitle: None,
            domain: domain.to_string(),
            original_path: original_path.to_string(),
            size_bytes,
            timestamp: Some(1_700_000_000),
            vault_id: "test-vault".into(),
            vault_label: "Test Vault".into(),
            payload: RecoveredPayload::FileBlob {
                vault_path: String::new(),
                file_id: Some(id.to_string()),
                blob_path: blob_path.to_string_lossy().to_string(),
                is_encrypted: false,
                protection_class: None,
                wrapped_key_hex: None,
                mime_type: "application/octet-stream".into(),
                magic_signature: None,
                zip_entries: None,
                zip_corrupted_salvaged: false,
            },
        }
    }

    #[test]
    fn organizes_images_videos_and_apps_into_dedicated_folders_in_both_modes() {
        let dummy = Path::new("dummy.bin");
        let cam_photo = sample_blob_item(
            "1",
            DataCategory::Photo,
            RecoveryOrigin::ActiveLive,
            "CameraRollDomain",
            "Media/DCIM/100APPLE/IMG_0001.JPG",
            "IMG_0001.JPG",
            dummy,
            100,
        );
        let cam_del_video = sample_blob_item(
            "2",
            DataCategory::Video,
            RecoveryOrigin::SoftDeletedTrash,
            "CameraRollDomain",
            "Media/DCIM/100APPLE/IMG_0002.MOV",
            "IMG_0002.MOV",
            dummy,
            100,
        );
        let wa_photo = sample_blob_item(
            "3",
            DataCategory::Photo,
            RecoveryOrigin::OrphanedCacheOrAttachment,
            "AppDomainGroup-group.net.whatsapp.WhatsApp.shared",
            "Message/Media/123/photo.jpg",
            "photo.jpg",
            dummy,
            100,
        );
        let wa_video = sample_blob_item(
            "4",
            DataCategory::Video,
            RecoveryOrigin::ActiveLive,
            "AppDomainGroup-group.net.whatsapp.WhatsApp.shared",
            "Message/Media/123/clip.mp4",
            "clip.mp4",
            dummy,
            100,
        );
        let tg_photo = sample_blob_item(
            "5",
            DataCategory::Photo,
            RecoveryOrigin::ActiveLive,
            "AppDomain-ph.telegra.Telegraph",
            "Documents/media/tg.jpg",
            "tg.jpg",
            dummy,
            100,
        );
        let custom_app_vid = sample_blob_item(
            "6",
            DataCategory::Video,
            RecoveryOrigin::ActiveLive,
            "AppDomain-com.mycompany.AwesomeCam.ShareExtension",
            "Documents/take1.mp4",
            "take1.mp4",
            dummy,
            100,
        );

        // Mode 1: ByTypeThenSource (default) -> Images/Camera Roll, Images/Apps/WhatsApp, Videos/Apps/WhatsApp
        assert_eq!(
            resolve_export_subfolder(&cam_photo, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Images").join("Camera Roll")
        );
        assert_eq!(
            resolve_export_subfolder(&cam_del_video, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Videos").join("Camera Roll (Deleted)")
        );
        assert_eq!(
            resolve_export_subfolder(&wa_photo, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Images").join("Apps").join("WhatsApp")
        );
        assert_eq!(
            resolve_export_subfolder(&wa_video, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Videos").join("Apps").join("WhatsApp")
        );
        assert_eq!(
            resolve_export_subfolder(&tg_photo, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Images").join("Apps").join("Telegram")
        );
        assert_eq!(
            resolve_export_subfolder(&custom_app_vid, ExportFolderMode::ByTypeThenSource),
            PathBuf::from("Videos").join("Apps").join("AwesomeCam")
        );

        // Mode 2: BySourceThenType -> Apps/WhatsApp/Images, Apps/WhatsApp/Videos, Camera Roll/Images
        assert_eq!(
            resolve_export_subfolder(&cam_photo, ExportFolderMode::BySourceThenType),
            PathBuf::from("Camera Roll").join("Images")
        );
        assert_eq!(
            resolve_export_subfolder(&cam_del_video, ExportFolderMode::BySourceThenType),
            PathBuf::from("Camera Roll").join("Videos (Deleted)")
        );
        assert_eq!(
            resolve_export_subfolder(&wa_photo, ExportFolderMode::BySourceThenType),
            PathBuf::from("Apps").join("WhatsApp").join("Images")
        );
        assert_eq!(
            resolve_export_subfolder(&wa_video, ExportFolderMode::BySourceThenType),
            PathBuf::from("Apps").join("WhatsApp").join("Videos")
        );
    }

    #[test]
    fn parallel_exporter_streams_progress_deduplicates_names_and_separates_folders() {
        let tmp = std::env::temp_dir().join(format!("recophone_par_exp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let src_dir = tmp.join("src");
        let dst_dir = tmp.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();

        let blob_a = src_dir.join("a.jpg");
        let blob_b = src_dir.join("b.mp4");
        std::fs::write(&blob_a, b"\xFF\xD8\xFF\xE0fake_jpeg_payload").unwrap();
        std::fs::write(&blob_b, b"\x00\x00\x00\x18ftypmp42fake_video_payload").unwrap();

        let items = vec![
            sample_blob_item(
                "cam1",
                DataCategory::Photo,
                RecoveryOrigin::ActiveLive,
                "CameraRollDomain",
                "Media/DCIM/100APPLE/IMG_1001.JPG",
                "IMG_1001.JPG",
                &blob_a,
                21,
            ),
            sample_blob_item(
                "wa1",
                DataCategory::Photo,
                RecoveryOrigin::ActiveLive,
                "AppDomain-net.whatsapp.WhatsApp",
                "Message/Media/same.jpg",
                "same.jpg",
                &blob_a,
                21,
            ),
            sample_blob_item(
                "wa2",
                DataCategory::Photo,
                RecoveryOrigin::ActiveLive,
                "AppDomain-net.whatsapp.WhatsApp",
                "Message/Media/other/same.jpg",
                "same.jpg",
                &blob_a,
                21,
            ),
            sample_blob_item(
                "wa_vid",
                DataCategory::Video,
                RecoveryOrigin::ActiveLive,
                "AppDomain-net.whatsapp.WhatsApp",
                "Message/Media/video.mp4",
                "video.mp4",
                &blob_b,
                30,
            ),
        ];

        let events = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let events_clone = events.clone();

        let rep = export_recovered_items_with_progress(
            &items,
            &dst_dir,
            &ExportOptions::default(),
            Arc::new(move |ev| {
                events_clone.lock().unwrap().push(ev);
            }),
        )
        .expect("parallel export succeeds");

        assert_eq!(rep.exported_files_count, 4);
        assert!(dst_dir.join("Images/Camera Roll/IMG_1001.JPG").is_file());
        assert!(dst_dir.join("Images/Apps/WhatsApp/same.jpg").is_file());
        assert!(dst_dir.join("Images/Apps/WhatsApp/same_1.jpg").is_file());
        assert!(dst_dir.join("Videos/Apps/WhatsApp/video.mp4").is_file());

        let captured = events.lock().unwrap();
        assert!(
            captured.len() >= 2,
            "expected live progress events during export"
        );
        assert_eq!(captured.last().unwrap().phase, "completed");
        assert!((captured.last().unwrap().overall_percent - 100.0).abs() < 0.01);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
