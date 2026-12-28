export interface MuxerStatus {
  port_open: boolean;
  apple_devices_installed: boolean;
  muxer_process_running: boolean;
  detected_binary_path: string | null;
  guidance: string;
}

export interface ConnectedDevice {
  udid: string;
  device_id: number;
  connection_type: string;
  device_name: string | null;
  product_type: string | null;
  friendly_model: string;
  ios_version: string | null;
  build_version: string | null;
  serial_number: string | null;
  is_paired: boolean;
  password_protected: boolean;
  backup_encrypted: boolean | null;
  total_capacity_bytes: number | null;
  free_capacity_bytes: number | null;
}

export type VaultSourceKind =
  | "live_usb_snapshot"
  | "local_mobile_sync"
  | "i_mazing_version"
  | "afc_triage_dump";

export interface DiscoveredVault {
  id: string;
  path: string;
  source_kind: VaultSourceKind;
  udid: string;
  device_name: string | null;
  product_type: string | null;
  friendly_model: string | null;
  ios_version: string | null;
  last_backup_date: string | null;
  is_encrypted: boolean;
  has_manifest_db: boolean;
  total_size_bytes: number;
}

export interface ProgressEvent {
  phase: string;
  current_item: string | null;
  items_done: number;
  bytes_done: number;
  bytes_total: number;
  overall_percent: number;
  message: string;
}

export type DataCategory =
  | "zip_and_archive"
  | "document"
  | "photo"
  | "video"
  | "audio_and_voice_memo"
  | "message"
  | "whatsapp_and_chat"
  | "note"
  | "contact_and_call"
  | "safari_and_web"
  | "other_file";

export type RecoveryOrigin =
  | "sqlite_wal_carved"
  | "sqlite_freelist_carved"
  | "soft_deleted_trash"
  | "orphaned_cache_or_attachment"
  | "magic_byte_carved_blob"
  | "thumbnail_derivative"
  | "historical_vault_diff"
  | "active_live";

export interface ZipEntryPreview {
  name: string;
  compressed_size: number;
  uncompressed_size: number;
  is_dir: boolean;
  crc32: number | null;
  salvaged_from_local_header: boolean;
}

export type RecoveredPayload =
  | {
      kind: "file_blob";
      vault_path: string;
      file_id: string | null;
      blob_path: string;
      is_encrypted: boolean;
      protection_class: number | null;
      wrapped_key_hex: string | null;
      mime_type: string;
      magic_signature: string | null;
      zip_entries: ZipEntryPreview[] | null;
      zip_corrupted_salvaged: boolean;
    }
  | {
      kind: "structured_record";
      db_domain: string;
      db_path: string;
      table_or_source: string;
      page_or_frame_info: string | null;
      sender_or_author: string | null;
      recipient_or_chat: string | null;
      title_or_subject: string | null;
      body_text: string;
      extra_fields: Record<string, string>;
    };

export interface RecoveredItem {
  id: string;
  category: DataCategory;
  origin: RecoveryOrigin;
  is_deleted_or_recovered: boolean;
  confidence: number;
  title: string;
  subtitle: string | null;
  domain: string;
  original_path: string;
  size_bytes: number;
  timestamp: number | null;
  vault_id: string;
  vault_label: string;
  payload: RecoveredPayload;
}

export interface ScanSummary {
  vaults_scanned: DiscoveredVault[];
  total_items: number;
  deleted_or_recovered_items: number;
  zip_archives_found: number;
  by_category: Record<string, number>;
  by_origin: Record<string, number>;
  warnings: string[];
}

export interface ScanCatalog {
  summary: ScanSummary;
  items: RecoveredItem[];
}

export interface ItemPreviewData {
  mime_type: string;
  data_base64: string | null;
  text_preview: string | null;
  truncated: boolean;
}

export type ExportFolderMode = "by_type_then_source" | "by_source_then_type";

export interface ExportReport {
  destination_dir: string;
  exported_files_count: number;
  exported_records_count: number;
  converted_photos_count: number;
  total_bytes_written: number;
  manifest_json_path: string;
  html_report_path: string;
  vcf_path: string | null;
  ics_path: string | null;
  chat_transcript_path: string | null;
  errors: string[];
}

export interface UpdateCheckInfo {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_title: string;
  release_notes: string;
  html_url: string;
  published_at: string | null;
  is_portable_install: boolean;
  asset_name: string | null;
  asset_download_url: string | null;
  asset_size_bytes: number;
  checksums_url: string | null;
}

export interface SystemStatusResponse {
  muxer: MuxerStatus;
  devices: ConnectedDevice[];
  vaults: DiscoveredVault[];
  default_vaults_root: string;
  free_disk_bytes: number;
  clean_demo?: boolean;
  app_version?: string;
  is_portable?: boolean;
}
