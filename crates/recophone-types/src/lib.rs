use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Status of the Windows usbmuxd / Apple Mobile Device service layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxerStatus {
    pub port_open: bool,
    pub apple_devices_installed: bool,
    pub muxer_process_running: bool,
    pub detected_binary_path: Option<String>,
    pub guidance: String,
}

/// Information about a live connected iOS device over USB/usbmuxd.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedDevice {
    pub udid: String,
    pub device_id: u32,
    pub connection_type: String,
    pub device_name: Option<String>,
    pub product_type: Option<String>,
    pub friendly_model: String,
    pub ios_version: Option<String>,
    pub build_version: Option<String>,
    pub serial_number: Option<String>,
    pub is_paired: bool,
    pub password_protected: bool,
    pub backup_encrypted: Option<bool>,
    pub total_capacity_bytes: Option<u64>,
    pub free_capacity_bytes: Option<u64>,
}

/// Streaming progress event emitted during live USB snapshot or forensic scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub phase: String,
    pub current_item: Option<String>,
    pub items_done: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub overall_percent: f64,
    pub message: String,
}

/// Source type of a backup or snapshot vault on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultSourceKind {
    LiveUsbSnapshot,
    LocalMobileSync,
    IMazingVersion,
    AfcTriageDump,
}

impl VaultSourceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::LiveUsbSnapshot => "Live USB Forensic Snapshot",
            Self::LocalMobileSync => "Local PC Backup (MobileSync)",
            Self::IMazingVersion => "Historical iMazing Snapshot",
            Self::AfcTriageDump => "Direct AFC / App Triage Dump",
        }
    }
}

/// Metadata for a discovered backup or forensic snapshot vault on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredVault {
    pub id: String,
    pub path: String,
    pub source_kind: VaultSourceKind,
    pub udid: String,
    pub device_name: Option<String>,
    pub product_type: Option<String>,
    pub friendly_model: Option<String>,
    pub ios_version: Option<String>,
    pub last_backup_date: Option<String>,
    pub is_encrypted: bool,
    pub has_manifest_db: bool,
    pub total_size_bytes: u64,
}

/// Reconstructed virtual filesystem entry from iOS Manifest.db or AFC dump.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsEntry {
    pub file_id: String,
    pub domain: String,
    pub relative_path: String,
    pub flags: u32,
    pub size: u64,
    pub mtime: Option<i64>,
    pub birthtime: Option<i64>,
    pub protection_class: Option<u32>,
    pub wrapped_encryption_key: Option<Vec<u8>>,
    pub digest: Option<Vec<u8>>,
    pub disk_blob_path: PathBuf,
    pub exists_on_disk: bool,
}

impl VfsEntry {
    pub fn is_regular_file(&self) -> bool {
        self.flags == 1 || (self.flags == 0 && self.exists_on_disk)
    }

    pub fn is_directory(&self) -> bool {
        self.flags == 2
    }

    pub fn file_name(&self) -> &str {
        self.relative_path
            .rsplit('/')
            .next()
            .unwrap_or(&self.relative_path)
    }
}

/// High-level data category for filtering in the UI and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataCategory {
    ZipAndArchive,
    Document,
    Photo,
    Video,
    AudioAndVoiceMemo,
    Message,
    WhatsAppAndChat,
    Note,
    ContactAndCall,
    SafariAndWeb,
    OtherFile,
}

impl DataCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ZipAndArchive => "ZIPs & Archives",
            Self::Document => "Documents & Files",
            Self::Photo => "Photos & Thumbnails",
            Self::Video => "Videos",
            Self::AudioAndVoiceMemo => "Audio & Voice Memos",
            Self::Message => "iMessage & SMS",
            Self::WhatsAppAndChat => "WhatsApp & Chats",
            Self::Note => "Apple Notes",
            Self::ContactAndCall => "Contacts & Call Logs",
            Self::SafariAndWeb => "Safari & Downloads",
            Self::OtherFile => "Other App Files",
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Self::ZipAndArchive => "zip_and_archive",
            Self::Document => "document",
            Self::Photo => "photo",
            Self::Video => "video",
            Self::AudioAndVoiceMemo => "audio_and_voice_memo",
            Self::Message => "message",
            Self::WhatsAppAndChat => "whatsapp_and_chat",
            Self::Note => "note",
            Self::ContactAndCall => "contact_and_call",
            Self::SafariAndWeb => "safari_and_web",
            Self::OtherFile => "other_file",
        }
    }
}

/// How an item was forensically recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOrigin {
    SqliteWalCarved,
    SqliteFreelistCarved,
    SoftDeletedTrash,
    OrphanedCacheOrAttachment,
    MagicByteCarvedBlob,
    ThumbnailDerivative,
    HistoricalVaultDiff,
    ActiveLive,
}

impl RecoveryOrigin {
    pub fn is_deleted_or_recovered(&self) -> bool {
        !matches!(self, Self::ActiveLive)
    }

    pub fn badge_label(&self) -> &'static str {
        match self {
            Self::SqliteWalCarved => "Deleted (Carved from WAL)",
            Self::SqliteFreelistCarved => "Deleted (Carved from Freelist/Slack)",
            Self::SoftDeletedTrash => "Deleted (Trash / Tombstone)",
            Self::OrphanedCacheOrAttachment => "Orphaned Attachment / Cache",
            Self::MagicByteCarvedBlob => "Magic-Byte Salvaged Blob",
            Self::ThumbnailDerivative => "Surviving Thumbnail Preview",
            Self::HistoricalVaultDiff => "Recovered from Historical PC Backup",
            Self::ActiveLive => "Active on Device",
        }
    }
}

/// Metadata for a single member inside a `.zip` archive (either standard Central Directory or salvaged Local File Header).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipEntryPreview {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_dir: bool,
    pub crc32: Option<u32>,
    pub salvaged_from_local_header: bool,
}

/// Payload details for either a recoverable binary file/archive or a carved database record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveredPayload {
    FileBlob {
        vault_path: String,
        file_id: Option<String>,
        blob_path: String,
        is_encrypted: bool,
        protection_class: Option<u32>,
        wrapped_key_hex: Option<String>,
        mime_type: String,
        magic_signature: Option<String>,
        zip_entries: Option<Vec<ZipEntryPreview>>,
        zip_corrupted_salvaged: bool,
    },
    StructuredRecord {
        db_domain: String,
        db_path: String,
        table_or_source: String,
        page_or_frame_info: Option<String>,
        sender_or_author: Option<String>,
        recipient_or_chat: Option<String>,
        title_or_subject: Option<String>,
        body_text: String,
        extra_fields: BTreeMap<String, String>,
    },
}

/// A single unified item in the RecoPhone recovery catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredItem {
    pub id: String,
    pub category: DataCategory,
    pub origin: RecoveryOrigin,
    pub is_deleted_or_recovered: bool,
    pub confidence: f32,
    pub title: String,
    pub subtitle: Option<String>,
    pub domain: String,
    pub original_path: String,
    pub size_bytes: u64,
    pub timestamp: Option<i64>,
    pub vault_id: String,
    pub vault_label: String,
    pub payload: RecoveredPayload,
}

/// Aggregate statistics for a completed forensic scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub vaults_scanned: Vec<DiscoveredVault>,
    pub total_items: usize,
    pub deleted_or_recovered_items: usize,
    pub zip_archives_found: usize,
    pub by_category: BTreeMap<String, usize>,
    pub by_origin: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
}

/// Full result returned by a forensic recovery scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanCatalog {
    pub summary: ScanSummary,
    pub items: Vec<RecoveredItem>,
}

/// Folder hierarchy layout when exporting recovered files to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExportFolderMode {
    /// Media/file type folders at top level (`Images`, `Videos`, `Audio`, `Archives (ZIP)`, `Documents`),
    /// separated inside into `Camera Roll`, `Thumbnails`, and `Apps/<AppName>`.
    #[default]
    ByTypeThenSource,
    /// App / Source folders at top level (`Camera Roll`, `Apps/<AppName>`, `Files (On My iPhone)`, `Messages`),
    /// separated inside into `Images`, `Videos`, `Audio`, `Archives (ZIP)`, and `Documents`.
    BySourceThenType,
}

/// Result of exporting selected recovered items to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReport {
    pub destination_dir: String,
    pub exported_files_count: usize,
    pub exported_records_count: usize,
    pub converted_photos_count: usize,
    pub total_bytes_written: u64,
    pub manifest_json_path: String,
    pub html_report_path: String,
    pub vcf_path: Option<String>,
    pub ics_path: Option<String>,
    pub chat_transcript_path: Option<String>,
    pub errors: Vec<String>,
}

/// Maps Apple internal ProductType identifiers (e.g. "iPhone14,3") to human-readable model names.
pub fn friendly_ios_model(product_type: Option<&str>) -> String {
    let raw = product_type.unwrap_or("").trim();
    match raw {
        // Legacy & Touch ID era
        "iPhone3,1" | "iPhone3,2" | "iPhone3,3" => "iPhone 4".to_string(),
        "iPhone4,1" => "iPhone 4s".to_string(),
        "iPhone5,1" | "iPhone5,2" => "iPhone 5".to_string(),
        "iPhone5,3" | "iPhone5,4" => "iPhone 5c".to_string(),
        "iPhone6,1" | "iPhone6,2" => "iPhone 5s".to_string(),
        "iPhone7,2" => "iPhone 6".to_string(),
        "iPhone7,1" => "iPhone 6 Plus".to_string(),
        "iPhone8,1" => "iPhone 6s".to_string(),
        "iPhone8,2" => "iPhone 6s Plus".to_string(),
        "iPhone8,4" => "iPhone SE (1st generation)".to_string(),
        "iPhone9,1" | "iPhone9,3" => "iPhone 7".to_string(),
        "iPhone9,2" | "iPhone9,4" => "iPhone 7 Plus".to_string(),
        "iPhone10,1" | "iPhone10,4" => "iPhone 8".to_string(),
        "iPhone10,2" | "iPhone10,5" => "iPhone 8 Plus".to_string(),
        "iPhone10,3" | "iPhone10,6" => "iPhone X".to_string(),
        // Face ID era (A12+)
        "iPhone11,2" => "iPhone XS".to_string(),
        "iPhone11,4" | "iPhone11,6" => "iPhone XS Max".to_string(),
        "iPhone11,8" => "iPhone XR".to_string(),
        "iPhone12,1" => "iPhone 11".to_string(),
        "iPhone12,3" => "iPhone 11 Pro".to_string(),
        "iPhone12,5" => "iPhone 11 Pro Max".to_string(),
        "iPhone12,8" => "iPhone SE (2nd generation)".to_string(),
        "iPhone13,1" => "iPhone 12 mini".to_string(),
        "iPhone13,2" => "iPhone 12".to_string(),
        "iPhone13,3" => "iPhone 12 Pro".to_string(),
        "iPhone13,4" => "iPhone 12 Pro Max".to_string(),
        "iPhone14,4" => "iPhone 13 mini".to_string(),
        "iPhone14,5" => "iPhone 13".to_string(),
        "iPhone14,2" => "iPhone 13 Pro".to_string(),
        "iPhone14,3" => "iPhone 13 Pro Max".to_string(),
        "iPhone14,6" => "iPhone SE (3rd generation)".to_string(),
        "iPhone14,7" => "iPhone 14".to_string(),
        "iPhone14,8" => "iPhone 14 Plus".to_string(),
        "iPhone15,2" => "iPhone 14 Pro".to_string(),
        "iPhone15,3" => "iPhone 14 Pro Max".to_string(),
        "iPhone15,4" => "iPhone 15".to_string(),
        "iPhone15,5" => "iPhone 15 Plus".to_string(),
        "iPhone16,1" => "iPhone 15 Pro".to_string(),
        "iPhone16,2" => "iPhone 15 Pro Max".to_string(),
        "iPhone17,3" => "iPhone 16".to_string(),
        "iPhone17,4" => "iPhone 16 Plus".to_string(),
        "iPhone17,1" => "iPhone 16 Pro".to_string(),
        "iPhone17,2" => "iPhone 16 Pro Max".to_string(),
        "iPhone17,5" => "iPhone 16e".to_string(),
        "iPhone18,3" => "iPhone 17".to_string(),
        "iPhone18,4" => "iPhone Air".to_string(),
        "iPhone18,1" => "iPhone 17 Pro".to_string(),
        "iPhone18,2" => "iPhone 17 Pro Max".to_string(),
        "iPhone18,5" => "iPhone 17e".to_string(),
        // iPhone 18 & Duo era
        "iPhone19,1" => "iPhone 18".to_string(),
        "iPhone19,2" | "iPhone19,6" => "iPhone 18 Pro".to_string(),
        "iPhone19,3" | "iPhone19,7" => "iPhone 18 Pro Max".to_string(),
        "iPhone19,4" | "iPhone19,8" => "iPhone Duo".to_string(),
        "iPhone19,5" => "iPhone 18 Air".to_string(),
        "" => "iOS Device".to_string(),
        other if other.starts_with("iPhone") => format!("iPhone ({other})"),
        other if other.starts_with("iPad") => format!("iPad ({other})"),
        other if other.starts_with("iPod") => format!("iPod touch ({other})"),
        other => other.to_string(),
    }
}

/// Metadata returned when checking GitHub Releases for a newer RecoPhone version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_title: String,
    pub release_notes: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub is_portable_install: bool,
    pub asset_name: Option<String>,
    pub asset_download_url: Option<String>,
    pub asset_size_bytes: u64,
    pub checksums_url: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::friendly_ios_model;

    #[test]
    fn maps_iphone_13_to_18_and_future_fallbacks() {
        assert_eq!(friendly_ios_model(Some("iPhone14,3")), "iPhone 13 Pro Max");
        assert_eq!(friendly_ios_model(Some("iPhone18,2")), "iPhone 17 Pro Max");
        assert_eq!(friendly_ios_model(Some("iPhone18,5")), "iPhone 17e");
        assert_eq!(friendly_ios_model(Some("iPhone19,1")), "iPhone 18");
        assert_eq!(friendly_ios_model(Some("iPhone19,2")), "iPhone 18 Pro");
        assert_eq!(friendly_ios_model(Some("iPhone19,3")), "iPhone 18 Pro Max");
        assert_eq!(friendly_ios_model(Some("iPhone19,7")), "iPhone 18 Pro Max");
        assert_eq!(friendly_ios_model(Some("iPhone19,4")), "iPhone Duo");
        assert_eq!(friendly_ios_model(Some("iPhone19,5")), "iPhone 18 Air");
        assert_eq!(friendly_ios_model(Some("iPhone20,1")), "iPhone (iPhone20,1)");
    }
}
