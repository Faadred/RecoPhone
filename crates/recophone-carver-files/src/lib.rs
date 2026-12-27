//! File, `.zip` Archive, `"On My iPhone"` (`FileProvider.LocalStorage`), Orphaned Attachment,
//! Magic-Byte Cache Blob, and `PhotoData/Thumbnails` Forensic Recovery Engine.

use anyhow::{Context, Result, bail};
use flate2::read::DeflateDecoder;
use recophone_manifest::LoadedVaultVfs;
use recophone_types::{
    DataCategory, DiscoveredVault, RecoveredItem, RecoveredPayload, RecoveryOrigin, VfsEntry,
    ZipEntryPreview,
};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Detected file format from magic bytes and/or extension.
#[derive(Debug, Clone)]
pub struct FileClassification {
    pub category: DataCategory,
    pub mime_type: String,
    pub magic_label: Option<String>,
    pub suggested_ext: &'static str,
    pub is_zip_container: bool,
}

/// Inspects the first up to 512 bytes of a file plus its path/extension to classify it accurately.
/// Detects `.zip` archives even when renamed to extensionless UUID cache blobs!
pub fn classify_file_bytes(prefix: &[u8], relative_path: &str) -> Option<FileClassification> {
    let lower_path = relative_path.to_ascii_lowercase();
    let ext = lower_path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, e)| e)
        .unwrap_or("");

    // 1. Magic-byte signature checks (highest forensic priority)
    if prefix.len() >= 4 {
        // PKZIP family: PK\x03\x04 (non-empty) or PK\x05\x06 (empty zip) or PK\x07\x08 (spanned)
        if prefix.starts_with(b"PK\x03\x04")
            || prefix.starts_with(b"PK\x05\x06")
            || prefix.starts_with(b"PK\x07\x08")
        {
            // Check if it's an Office OpenXML document or IPA/EPUB vs true ZIP archive
            let header_ascii = String::from_utf8_lossy(prefix);
            if ext == "docx" || header_ascii.contains("word/") {
                return Some(FileClassification {
                    category: DataCategory::Document,
                    mime_type:
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                            .into(),
                    magic_label: Some("DOCX (OOXML ZIP)".into()),
                    suggested_ext: "docx",
                    is_zip_container: false,
                });
            }
            if ext == "xlsx" || header_ascii.contains("xl/") {
                return Some(FileClassification {
                    category: DataCategory::Document,
                    mime_type:
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".into(),
                    magic_label: Some("XLSX (OOXML ZIP)".into()),
                    suggested_ext: "xlsx",
                    is_zip_container: false,
                });
            }
            if ext == "pptx" || header_ascii.contains("ppt/") {
                return Some(FileClassification {
                    category: DataCategory::Document,
                    mime_type:
                        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                            .into(),
                    magic_label: Some("PPTX (OOXML ZIP)".into()),
                    suggested_ext: "pptx",
                    is_zip_container: false,
                });
            }
            if ext == "epub" || header_ascii.contains("epub+zip") {
                return Some(FileClassification {
                    category: DataCategory::Document,
                    mime_type: "application/epub+zip".into(),
                    magic_label: Some("EPUB Book".into()),
                    suggested_ext: "epub",
                    is_zip_container: false,
                });
            }

            return Some(FileClassification {
                category: DataCategory::ZipAndArchive,
                mime_type: "application/zip".into(),
                magic_label: Some("PKZIP Archive (PK\\x03\\x04)".into()),
                suggested_ext: "zip",
                is_zip_container: true,
            });
        }

        // 7-Zip: 37 7A BC AF 27 1C
        if prefix.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
            return Some(FileClassification {
                category: DataCategory::ZipAndArchive,
                mime_type: "application/x-7z-compressed".into(),
                magic_label: Some("7-Zip Archive".into()),
                suggested_ext: "7z",
                is_zip_container: false,
            });
        }

        // RAR4 / RAR5: 52 61 72 21 1A 07
        if prefix.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]) {
            return Some(FileClassification {
                category: DataCategory::ZipAndArchive,
                mime_type: "application/vnd.rar".into(),
                magic_label: Some("RAR Archive".into()),
                suggested_ext: "rar",
                is_zip_container: false,
            });
        }

        // TAR (`ustar` at offset 257)
        if prefix.len() >= 262 && &prefix[257..262] == b"ustar" {
            return Some(FileClassification {
                category: DataCategory::ZipAndArchive,
                mime_type: "application/x-tar".into(),
                magic_label: Some("POSIX TAR Archive".into()),
                suggested_ext: "tar",
                is_zip_container: false,
            });
        }

        // GZIP: 1F 8B 08 (only treat as user archive when in user/files/downloads/attachments or .gz/.tgz)
        if prefix.starts_with(&[0x1F, 0x8B, 0x08])
            && (matches!(ext, "gz" | "tgz")
                || is_user_facing_container_path(&lower_path))
        {
            return Some(FileClassification {
                category: DataCategory::ZipAndArchive,
                mime_type: "application/gzip".into(),
                magic_label: Some("GZIP Compressed Archive".into()),
                suggested_ext: "gz",
                is_zip_container: false,
            });
        }

        // PDF: %PDF-
        if prefix.starts_with(b"%PDF-") {
            return Some(FileClassification {
                category: DataCategory::Document,
                mime_type: "application/pdf".into(),
                magic_label: Some("PDF Document (%PDF)".into()),
                suggested_ext: "pdf",
                is_zip_container: false,
            });
        }

        // Legacy OLE2 Office Doc: D0 CF 11 E0 A1 B1 1A E1
        if prefix.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            return Some(FileClassification {
                category: DataCategory::Document,
                mime_type: "application/msword".into(),
                magic_label: Some("OLE2 Office Document".into()),
                suggested_ext: "doc",
                is_zip_container: false,
            });
        }

        // JPEG: FF D8 FF
        if prefix.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some(FileClassification {
                category: DataCategory::Photo,
                mime_type: "image/jpeg".into(),
                magic_label: Some("JPEG Image".into()),
                suggested_ext: "jpg",
                is_zip_container: false,
            });
        }

        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if prefix.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
            return Some(FileClassification {
                category: DataCategory::Photo,
                mime_type: "image/png".into(),
                magic_label: Some("PNG Image".into()),
                suggested_ext: "png",
                is_zip_container: false,
            });
        }

        // GIF: GIF87a / GIF89a
        if prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a") {
            return Some(FileClassification {
                category: DataCategory::Photo,
                mime_type: "image/gif".into(),
                magic_label: Some("GIF Image".into()),
                suggested_ext: "gif",
                is_zip_container: false,
            });
        }

        // RIFF WEBP / WAV
        if prefix.len() >= 12 && &prefix[0..4] == b"RIFF" {
            if &prefix[8..12] == b"WEBP" {
                return Some(FileClassification {
                    category: DataCategory::Photo,
                    mime_type: "image/webp".into(),
                    magic_label: Some("WebP Image".into()),
                    suggested_ext: "webp",
                    is_zip_container: false,
                });
            }
            if &prefix[8..12] == b"WAVE" {
                return Some(FileClassification {
                    category: DataCategory::AudioAndVoiceMemo,
                    mime_type: "audio/wav".into(),
                    magic_label: Some("WAV Audio".into()),
                    suggested_ext: "wav",
                    is_zip_container: false,
                });
            }
        }

        // ISO Base Media File Format (`ftyp` at bytes 4..8): HEIC, MOV, MP4, M4A
        if prefix.len() >= 12 && &prefix[4..8] == b"ftyp" {
            let brand = &prefix[8..12];
            if matches!(
                brand,
                b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" | b"avif"
            ) {
                return Some(FileClassification {
                    category: DataCategory::Photo,
                    mime_type: "image/heic".into(),
                    magic_label: Some("HEIC / HEIF Photo".into()),
                    suggested_ext: "heic",
                    is_zip_container: false,
                });
            }
            if brand == b"M4A " || ext == "m4a" {
                return Some(FileClassification {
                    category: DataCategory::AudioAndVoiceMemo,
                    mime_type: "audio/mp4".into(),
                    magic_label: Some("Apple M4A / Voice Memo".into()),
                    suggested_ext: "m4a",
                    is_zip_container: false,
                });
            }
            return Some(FileClassification {
                category: DataCategory::Video,
                mime_type: if brand == b"qt  " {
                    "video/quicktime".into()
                } else {
                    "video/mp4".into()
                },
                magic_label: Some("QuickTime / MP4 Video".into()),
                suggested_ext: if brand == b"qt  " { "mov" } else { "mp4" },
                is_zip_container: false,
            });
        }

        // Matroska / WebM (.mkv / .webm): 1A 45 DF A3 (EBML header — common in Jellyfin & LocalSend!)
        if prefix.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            return Some(FileClassification {
                category: DataCategory::Video,
                mime_type: "video/x-matroska".into(),
                magic_label: Some("MKV / WebM Video (EBML)".into()),
                suggested_ext: "mkv",
                is_zip_container: false,
            });
        }

        // Ogg / WhatsApp Opus voice messages (`OggS`)
        if prefix.starts_with(b"OggS") {
            return Some(FileClassification {
                category: DataCategory::AudioAndVoiceMemo,
                mime_type: "audio/ogg".into(),
                magic_label: Some("Ogg / Opus Voice Note".into()),
                suggested_ext: "opus",
                is_zip_container: false,
            });
        }

        // CoreAudio (`caff`) or MP3 (`ID3`)
        if prefix.starts_with(b"caff") {
            return Some(FileClassification {
                category: DataCategory::AudioAndVoiceMemo,
                mime_type: "audio/x-caf".into(),
                magic_label: Some("CoreAudio CAF".into()),
                suggested_ext: "caf",
                is_zip_container: false,
            });
        }
        if prefix.starts_with(b"ID3") || (prefix[0] == 0xFF && (prefix[1] & 0xE0) == 0xE0 && matches!(ext, "mp3" | "aac")) {
            return Some(FileClassification {
                category: DataCategory::AudioAndVoiceMemo,
                mime_type: "audio/mpeg".into(),
                magic_label: Some("MP3 / AAC Audio".into()),
                suggested_ext: "mp3",
                is_zip_container: false,
            });
        }
    }

    // 2. Fallback extension-based classification for user documents & `.ithmb` thumbnail caches
    match ext {
        "zip" | "cbz" => Some(FileClassification {
            category: DataCategory::ZipAndArchive,
            mime_type: "application/zip".into(),
            magic_label: None,
            suggested_ext: "zip",
            is_zip_container: true,
        }),
        "7z" | "rar" | "tar" | "tgz" | "bz2" | "xz" => Some(FileClassification {
            category: DataCategory::ZipAndArchive,
            mime_type: "application/octet-stream".into(),
            magic_label: None,
            suggested_ext: "zip",
            is_zip_container: false,
        }),
        "pdf" | "txt" | "md" | "csv" | "rtf" | "doc" | "docx" | "xls" | "xlsx" | "ppt"
        | "pptx" | "pages" | "numbers" | "key" | "vcf" | "ics" => Some(FileClassification {
            category: DataCategory::Document,
            mime_type: "application/octet-stream".into(),
            magic_label: None,
            suggested_ext: "txt",
            is_zip_container: false,
        }),
        "ithmb" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "application/x-apple-ithmb".into(),
            magic_label: Some("Apple ITHMB Thumbnail Cache".into()),
            suggested_ext: "ithmb",
            is_zip_container: false,
        }),
        "heic" | "heif" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "image/heic".into(),
            magic_label: None,
            suggested_ext: "heic",
            is_zip_container: false,
        }),
        "png" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "image/png".into(),
            magic_label: None,
            suggested_ext: "png",
            is_zip_container: false,
        }),
        "gif" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "image/gif".into(),
            magic_label: None,
            suggested_ext: "gif",
            is_zip_container: false,
        }),
        "webp" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "image/webp".into(),
            magic_label: None,
            suggested_ext: "webp",
            is_zip_container: false,
        }),
        "jpg" | "jpeg" | "dng" | "tif" | "tiff" => Some(FileClassification {
            category: DataCategory::Photo,
            mime_type: "image/jpeg".into(),
            magic_label: None,
            suggested_ext: "jpg",
            is_zip_container: false,
        }),
        "mov" | "mp4" | "m4v" | "avi" | "mkv" => Some(FileClassification {
            category: DataCategory::Video,
            mime_type: "video/mp4".into(),
            magic_label: None,
            suggested_ext: "mp4",
            is_zip_container: false,
        }),
        "m4a" | "mp3" | "wav" | "opus" | "amr" | "aac" => Some(FileClassification {
            category: DataCategory::AudioAndVoiceMemo,
            mime_type: "audio/mp4".into(),
            magic_label: None,
            suggested_ext: "m4a",
            is_zip_container: false,
        }),
        _ => {
            // Keep ALL arbitrary user files stored inside "On My iPhone" (`FileProvider.LocalStorage`),
            // Downloads, App `Documents/` (LocalSend, Jellyfin, Streamyfin, VLC, Chrome, Firefox), or `.Trash`!
            if is_user_facing_container_path(&lower_path) && !lower_path.ends_with(".ds_store") {
                Some(FileClassification {
                    category: DataCategory::Document,
                    mime_type: "application/octet-stream".into(),
                    magic_label: None,
                    suggested_ext: "bin",
                    is_zip_container: false,
                })
            } else {
                None
            }
        }
    }
}

fn is_user_facing_container_path(lower_path: &str) -> bool {
    lower_path.contains("file provider storage")
        || lower_path.starts_with("documents/")
        || lower_path.contains("/documents/")
        || lower_path.contains("downloads/")
        || lower_path.contains(".download/")
        || lower_path.contains("/.trash/")
        || lower_path.starts_with(".trash/")
        || lower_path.contains("sms/attachments/")
        || lower_path.contains("message/media/")
        || lower_path.contains("recordings/")
}

/// Inspects a `.zip` archive buffer: first tries standard Central Directory parsing via `zip::ZipArchive`,
/// and if the ZIP is truncated or corrupted, falls back to scanning raw `PK\x03\x04` Local File Headers!
pub fn inspect_or_salvage_zip(bytes: &[u8]) -> (Vec<ZipEntryPreview>, bool) {
    if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
        let mut previews = Vec::with_capacity(archive.len().min(500));
        for idx in 0..archive.len().min(500) {
            if let Ok(file) = archive.by_index_raw(idx) {
                previews.push(ZipEntryPreview {
                    name: file.name().to_string(),
                    compressed_size: file.compressed_size(),
                    uncompressed_size: file.size(),
                    is_dir: file.is_dir(),
                    crc32: Some(file.crc32()),
                    salvaged_from_local_header: false,
                });
            }
        }
        if !previews.is_empty() || archive.is_empty() {
            return (previews, false);
        }
    }

    // Fallback: Raw PK\x03\x04 Local File Header salvager for truncated / corrupted ZIP caches!
    let salvaged = salvage_zip_local_headers(bytes);
    (salvaged, true)
}

/// Walks raw bytes scanning for `50 4B 03 04` (`PK\x03\x04`) Local File Headers even if EOF / Central Directory is destroyed.
pub fn salvage_zip_local_headers(bytes: &[u8]) -> Vec<ZipEntryPreview> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos + 30 <= bytes.len() && entries.len() < 500 {
        let Some(rel) = find_subslice(&bytes[pos..], b"PK\x03\x04") else {
            break;
        };
        let hdr = pos + rel;
        if hdr + 30 > bytes.len() {
            break;
        }

        let crc32 = u32::from_le_bytes(bytes[hdr + 14..hdr + 18].try_into().unwrap());
        let comp_size = u32::from_le_bytes(bytes[hdr + 18..hdr + 22].try_into().unwrap()) as u64;
        let uncomp_size = u32::from_le_bytes(bytes[hdr + 22..hdr + 26].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes(bytes[hdr + 26..hdr + 28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(bytes[hdr + 28..hdr + 30].try_into().unwrap()) as usize;

        if name_len == 0 || name_len > 1024 || hdr + 30 + name_len > bytes.len() {
            pos = hdr + 4;
            continue;
        }

        let name = String::from_utf8_lossy(&bytes[hdr + 30..hdr + 30 + name_len]).to_string();
        let is_dir = name.ends_with('/');

        entries.push(ZipEntryPreview {
            name,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            is_dir,
            crc32: Some(crc32),
            salvaged_from_local_header: true,
        });

        let data_start = hdr + 30 + name_len + extra_len;
        let advance = if comp_size > 0 && (data_start + comp_size as usize) <= bytes.len() {
            data_start + comp_size as usize
        } else {
            hdr + 30 + name_len
        };
        pos = advance.max(hdr + 4);
    }

    entries
}

/// Extracts a single member file from a `.zip` byte slice—using Central Directory when intact,
/// or raw `DeflateDecoder` / Stored slice extraction when the `.zip` Central Directory is corrupted!
pub fn extract_zip_member_bytes(zip_bytes: &[u8], member_name: &str) -> Result<Vec<u8>> {
    if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(zip_bytes)) {
        if let Ok(mut f) = archive.by_name(member_name) {
            let mut out = Vec::with_capacity(f.size() as usize);
            f.read_to_end(&mut out)?;
            return Ok(out);
        }
    }

    // Fallback: locate member in raw Local File Headers
    let mut pos = 0usize;
    while pos + 30 <= zip_bytes.len() {
        let Some(rel) = find_subslice(&zip_bytes[pos..], b"PK\x03\x04") else {
            break;
        };
        let hdr = pos + rel;
        if hdr + 30 > zip_bytes.len() {
            break;
        }

        let method = u16::from_le_bytes(zip_bytes[hdr + 8..hdr + 10].try_into().unwrap());
        let comp_size =
            u32::from_le_bytes(zip_bytes[hdr + 18..hdr + 22].try_into().unwrap()) as usize;
        let name_len =
            u16::from_le_bytes(zip_bytes[hdr + 26..hdr + 28].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(zip_bytes[hdr + 28..hdr + 30].try_into().unwrap()) as usize;

        if hdr + 30 + name_len > zip_bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&zip_bytes[hdr + 30..hdr + 30 + name_len]);
        let data_start = hdr + 30 + name_len + extra_len;

        if name == member_name && data_start <= zip_bytes.len() {
            let end = if comp_size > 0 && data_start + comp_size <= zip_bytes.len() {
                data_start + comp_size
            } else {
                // Scan until next PK header or EOF
                find_subslice(&zip_bytes[data_start..], b"PK\x03\x04")
                    .or_else(|| find_subslice(&zip_bytes[data_start..], b"PK\x01\x02"))
                    .map(|off| data_start + off)
                    .unwrap_or(zip_bytes.len())
            };
            let payload = &zip_bytes[data_start..end];
            return match method {
                0 => Ok(payload.to_vec()),
                8 => {
                    let mut dec = DeflateDecoder::new(payload);
                    let mut out = Vec::new();
                    let _ = dec.read_to_end(&mut out);
                    if out.is_empty() && !payload.is_empty() {
                        bail!("Deflate salvage produced 0 bytes from damaged ZIP stream");
                    }
                    Ok(out)
                }
                other => bail!("Unsupported ZIP compression method {other} in damaged archive"),
            };
        }

        pos = (data_start + comp_size).max(hdr + 4);
    }

    bail!("Member '{member_name}' not found in ZIP archive")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Active database reference index used to detect Trashed Photos (`ZTRASHEDSTATE > 0`) and
/// Orphaned Attachments (files still sitting in `SMS/Attachments` or `WhatsApp/Message/Media` after DB row deletion).
#[derive(Default)]
struct ActiveDbReferenceMap {
    has_sms_db: bool,
    active_sms_attachment_suffixes: HashSet<String>,
    has_whatsapp_db: bool,
    active_whatsapp_media_suffixes: HashSet<String>,
    photos_trashed_map: HashMap<String, bool>, // lowercased "directory/filename" -> is_trashed
}

fn build_active_db_reference_map(vfs: &LoadedVaultVfs) -> ActiveDbReferenceMap {
    let mut map = ActiveDbReferenceMap::default();

    for entry in &vfs.entries {
        if !entry.is_regular_file() || !entry.exists_on_disk {
            continue;
        }

        // 1. iMessage / SMS attachment pointers
        if entry.domain == "HomeDomain" && entry.relative_path == "Library/SMS/sms.db" {
            if let Ok(bytes) = vfs.read_entry_bytes(entry) {
                if let Some(conn) = open_temp_readonly_sqlite(&bytes, "sms_ref") {
                    map.has_sms_db = true;
                    if let Ok(mut stmt) = conn.prepare("SELECT filename FROM attachment WHERE filename IS NOT NULL") {
                        if let Ok(mut rows) = stmt.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                if let Ok(fname) = r.get::<_, String>(0) {
                                    let norm = normalize_attachment_suffix(&fname);
                                    if !norm.is_empty() {
                                        map.active_sms_attachment_suffixes.insert(norm);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. WhatsApp media pointers
        if entry.domain.contains("net.whatsapp.WhatsApp")
            && entry.relative_path.ends_with("ChatStorage.sqlite")
        {
            if let Ok(bytes) = vfs.read_entry_bytes(entry) {
                if let Some(conn) = open_temp_readonly_sqlite(&bytes, "wa_ref") {
                    map.has_whatsapp_db = true;
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT ZMEDIALOCALPATH FROM ZWAMEDIAITEM WHERE ZMEDIALOCALPATH IS NOT NULL",
                    ) {
                        if let Ok(mut rows) = stmt.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                if let Ok(p) = r.get::<_, String>(0) {
                                    let norm = p.trim_start_matches('/').to_ascii_lowercase();
                                    if !norm.is_empty() {
                                        map.active_whatsapp_media_suffixes.insert(norm);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Camera Roll Photos.sqlite (`ZTRASHEDSTATE`)
        if entry.domain == "CameraRollDomain"
            && entry.relative_path == "Media/PhotoData/Photos.sqlite"
        {
            if let Ok(bytes) = vfs.read_entry_bytes(entry) {
                if let Some(conn) = open_temp_readonly_sqlite(&bytes, "photos_ref") {
                    let query = "SELECT ZDIRECTORY, ZFILENAME, ZTRASHEDSTATE FROM ZASSET WHERE ZFILENAME IS NOT NULL";
                    if let Ok(mut stmt) = conn.prepare(query) {
                        if let Ok(mut rows) = stmt.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                let dir = r.get::<_, Option<String>>(0).ok().flatten().unwrap_or_default();
                                let fname = r.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default();
                                let trashed = r.get::<_, Option<i64>>(2).ok().flatten().unwrap_or(0);
                                if !fname.is_empty() {
                                    let key = format!("{}/{}", dir.trim_matches('/'), fname)
                                        .trim_start_matches('/')
                                        .to_ascii_lowercase();
                                    map.photos_trashed_map.insert(key, trashed > 0);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    map
}

fn normalize_attachment_suffix(raw: &str) -> String {
    let s = raw.replace('\\', "/").to_ascii_lowercase();
    if let Some(idx) = s.find("library/sms/attachments/") {
        s[idx..].to_string()
    } else {
        s.trim_start_matches("~/").trim_start_matches('/').to_string()
    }
}

fn open_temp_readonly_sqlite(bytes: &[u8], tag: &str) -> Option<Connection> {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let tmp = std::env::temp_dir().join(format!(
        "recophone_{}_{}.sqlite",
        tag,
        std::process::id()
    ));
    std::fs::write(&tmp, bytes).ok()?;
    let conn = Connection::open_with_flags(
        &tmp,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok();
    // Connection holds handle on Windows until dropped; clean up best-effort on next run or drop
    conn
}

/// Scans all files inside a `LoadedVaultVfs`, classifying `.zip` archives (with member previews & corrupted ZIP salvaging),
/// `"On My iPhone"` (`FileProvider.LocalStorage` + `.Trash`), Safari Downloads, orphaned SMS/WhatsApp attachments,
/// magic-byte extensionless cache blobs, and `PhotoData/Thumbnails` previews.
pub fn scan_vault_files(
    vault_meta: &DiscoveredVault,
    vfs: &LoadedVaultVfs,
    historical_diff_only_keys: Option<&HashSet<(String, String)>>,
) -> Vec<RecoveredItem> {
    let ref_map = if historical_diff_only_keys.is_none() {
        build_active_db_reference_map(vfs)
    } else {
        ActiveDbReferenceMap::default()
    };

    let vault_label = format!(
        "{} ({})",
        vault_meta
            .friendly_model
            .as_deref()
            .unwrap_or("iOS Vault"),
        vault_meta.source_kind.label()
    );

    let mut recovered = Vec::new();

    for entry in &vfs.entries {
        if !entry.is_regular_file() || !entry.exists_on_disk || entry.size == 0 {
            continue;
        }

        if let Some(diff_set) = historical_diff_only_keys {
            if !diff_set.contains(&(entry.domain.clone(), entry.relative_path.clone())) {
                continue;
            }
        }

        if is_noisy_internal_system_blob(&entry.domain, &entry.relative_path) {
            continue;
        }

        let prefix = match vfs.read_entry_prefix(entry, 512) {
            Ok(p) => p,
            Err(_) => continue,
        };

        // Skip raw SQLite databases here (handled deeply by recophone-sqlite-carver!)
        if prefix.starts_with(b"SQLite format 3\0") {
            continue;
        }

        let Some(class) = classify_file_bytes(&prefix, &entry.relative_path) else {
            continue;
        };

        let (origin, confidence) = if historical_diff_only_keys.is_some() {
            (RecoveryOrigin::HistoricalVaultDiff, 1.0)
        } else {
            determine_file_origin(entry, &class, &ref_map)
        };

        // Inspect / salvage ZIP archive members when it's a ZIP container (up to 512 MB direct memory inspection)
        let (zip_entries, zip_corrupted_salvaged) =
            if class.is_zip_container && entry.size <= 512 * 1024 * 1024 {
                match vfs.read_entry_bytes(entry) {
                    Ok(full_bytes) => {
                        let (entries_list, salvaged) = inspect_or_salvage_zip(&full_bytes);
                        (Some(entries_list), salvaged)
                    }
                    Err(_) => (None, false),
                }
            } else {
                (None, false)
            };

        let base_name = entry.file_name();
        let has_ext = base_name.contains('.');
        let title = if !has_ext && class.magic_label.is_some() {
            format!("{}.{}", base_name, class.suggested_ext)
        } else {
            base_name.to_string()
        };

        let subtitle = if let Some(ref zlist) = zip_entries {
            if zip_corrupted_salvaged {
                Some(format!(
                    "Salvaged {} member files from damaged ZIP headers • {}",
                    zlist.len(),
                    entry.domain
                ))
            } else {
                Some(format!(
                    "ZIP Archive ({} files inside) • {}",
                    zlist.len(),
                    entry.domain
                ))
            }
        } else {
            Some(format!("{} • {}", origin.badge_label(), entry.domain))
        };

        let wrapped_key_hex = entry
            .wrapped_encryption_key
            .as_ref()
            .map(hex::encode);

        recovered.push(RecoveredItem {
            id: format!("{}:file:{}", vault_meta.id, entry.file_id),
            category: class.category,
            origin,
            is_deleted_or_recovered: origin.is_deleted_or_recovered() || zip_corrupted_salvaged,
            confidence,
            title,
            subtitle,
            domain: entry.domain.clone(),
            original_path: entry.relative_path.clone(),
            size_bytes: entry.size,
            timestamp: entry.mtime.or(entry.birthtime),
            vault_id: vault_meta.id.clone(),
            vault_label: vault_label.clone(),
            payload: RecoveredPayload::FileBlob {
                vault_path: vault_meta.path.clone(),
                file_id: Some(entry.file_id.clone()),
                blob_path: entry.disk_blob_path.to_string_lossy().to_string(),
                is_encrypted: vfs.is_encrypted && entry.wrapped_encryption_key.is_some(),
                protection_class: entry.protection_class,
                wrapped_key_hex,
                mime_type: class.mime_type,
                magic_signature: class.magic_label,
                zip_entries,
                zip_corrupted_salvaged,
            },
        });
    }

    recovered
}

fn determine_file_origin(
    entry: &VfsEntry,
    class: &FileClassification,
    ref_map: &ActiveDbReferenceMap,
) -> (RecoveryOrigin, f32) {
    let lower_path = entry.relative_path.to_ascii_lowercase();
    let lower_domain = entry.domain.to_ascii_lowercase();

    // 1. Explicit Trash / Recently Deleted / Mutations paths
    if lower_path.contains("/.trash/")
        || lower_path.starts_with(".trash/")
        || lower_path.contains("/trash/")
        || lower_path.contains("recently deleted")
        || lower_path.contains("deleted/")
    {
        return (RecoveryOrigin::SoftDeletedTrash, 0.98);
    }

    // 2. CameraRollDomain Photos.sqlite `ZTRASHEDSTATE > 0` or orphaned DCIM file
    if entry.domain == "CameraRollDomain" {
        if lower_path.contains("photodata/thumbnails/") || lower_path.ends_with(".ithmb") {
            return (RecoveryOrigin::ThumbnailDerivative, 0.85);
        }
        if let Some(rel_media) = lower_path.strip_prefix("media/") {
            if let Some(&is_trashed) = ref_map.photos_trashed_map.get(rel_media) {
                if is_trashed {
                    return (RecoveryOrigin::SoftDeletedTrash, 0.99);
                }
            } else if rel_media.starts_with("dcim/") && !ref_map.photos_trashed_map.is_empty() {
                // Present in DCIM on disk, yet no longer indexed in active ZASSET table!
                return (RecoveryOrigin::OrphanedCacheOrAttachment, 0.92);
            }
        }
    }

    if lower_path.contains("thumbnails/")
        || lower_path.ends_with(".ithmb")
        || lower_domain.contains("quicklook")
    {
        return (RecoveryOrigin::ThumbnailDerivative, 0.85);
    }

    // Partial / aborted / deleted Safari & browser `.download` bundles
    if lower_path.contains(".download/") || lower_path.ends_with(".crdownload") || lower_path.ends_with(".part") {
        return (RecoveryOrigin::OrphanedCacheOrAttachment, 0.91);
    }

    // 3. Orphaned iMessage / SMS Attachments
    if lower_path.starts_with("library/sms/attachments/") && ref_map.has_sms_db {
        if !ref_map.active_sms_attachment_suffixes.contains(&lower_path) {
            return (RecoveryOrigin::OrphanedCacheOrAttachment, 0.95);
        }
    }

    // 4. Orphaned WhatsApp Media Attachments
    if lower_domain.contains("net.whatsapp.whatsapp")
        && lower_path.starts_with("message/media/")
        && ref_map.has_whatsapp_db
    {
        let suffix = lower_path.trim_start_matches("message/");
        if !ref_map.active_whatsapp_media_suffixes.contains(&lower_path)
            && !ref_map.active_whatsapp_media_suffixes.contains(suffix)
        {
            return (RecoveryOrigin::OrphanedCacheOrAttachment, 0.94);
        }
    }

    // 5. Extensionless or tmp/cache blobs salvaged via Magic Bytes (e.g. cached .zip in Safari/WebKit/App Caches!)
    let fname = entry.file_name().to_ascii_lowercase();
    let is_cache_or_tmp = lower_path.contains("/caches/")
        || lower_path.contains("/tmp/")
        || lower_path.contains("webkit/")
        || fname.ends_with(".tmp")
        || fname.ends_with(".dat")
        || fname.ends_with(".bin")
        || !fname.contains('.');

    if is_cache_or_tmp && class.magic_label.is_some() {
        return (RecoveryOrigin::MagicByteCarvedBlob, 0.90);
    }

    (RecoveryOrigin::ActiveLive, 1.0)
}

fn is_noisy_internal_system_blob(domain: &str, relative_path: &str) -> bool {
    let lp = relative_path.to_ascii_lowercase();
    let ld = domain.to_ascii_lowercase();

    // NEVER skip anything inside "Files App -> On My iPhone" (`FileProvider.LocalStorage`) or `.Trash`!
    if ld.contains("fileprovider.localstorage")
        || lp.contains("file provider storage")
        || lp.contains("/.trash/")
        || lp.starts_with(".trash/")
    {
        return lp.ends_with(".ds_store");
    }

    if lp.ends_with(".plist")
        || lp.ends_with(".strings")
        || lp.ends_with(".nib")
        || lp.ends_with(".car")
        || lp.ends_with(".momd")
        || lp.ends_with(".omo")
        || lp.ends_with(".ktx")
        || lp.contains("com.apple.dyld")
        || lp.contains("shadercache")
        || lp.contains("splashboard")
    {
        return true;
    }
    domain == "SystemPreferencesDomain" || domain == "WirelessDomain" || domain == "KeychainDomain"
}

type KeybagCacheKey = (PathBuf, u64, [u8; 32]);

static KEYBAG_CACHE: OnceLock<Mutex<HashMap<KeybagCacheKey, Arc<recophone_crypto::BackupKeybag>>>> =
    OnceLock::new();

/// Loads and unlocks the `BackupKeyBag` for `vault_path` directly from `Manifest.plist`
/// (without re-indexing `Manifest.db`), caching the unlocked keybag in memory so batch exports
/// and repeated UI previews skip the 10M-round PBKDF2 derivation.
pub fn load_cached_unlocked_keybag(
    vault_path: &Path,
    password: Option<&str>,
) -> Result<Arc<recophone_crypto::BackupKeybag>> {
    let effective_pw = recophone_manifest::resolve_effective_vault_password(vault_path, password);
    let pw = effective_pw
        .as_deref()
        .context("Backup password is required to decrypt this file")?;

    let manifest_plist = vault_path.join("Manifest.plist");
    let mtime_secs = std::fs::metadata(&manifest_plist)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut pw_hash = [0u8; 32];
    pw_hash.copy_from_slice(&Sha256::digest(pw.as_bytes()));
    let cache_key = (vault_path.to_path_buf(), mtime_secs, pw_hash);

    let cache = KEYBAG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(&cache_key) {
            return Ok(existing.clone());
        }
    }

    let mut bag = recophone_crypto::BackupKeybag::from_manifest_plist(&manifest_plist)?
        .context("Could not load BackupKeyBag from Manifest.plist")?;
    if !bag.is_unlocked() {
        bag.unlock(pw)?;
    }
    let arc_bag = Arc::new(bag);

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(cache_key, arc_bag.clone());
    }

    Ok(arc_bag)
}

/// Convenience helper for reading and (if encrypted) decrypting a `FileBlob` payload on demand (for preview or export).
pub fn read_recovered_blob_bytes(item: &RecoveredItem, password: Option<&str>) -> Result<Vec<u8>> {
    let RecoveredPayload::FileBlob {
        vault_path,
        blob_path,
        is_encrypted,
        protection_class,
        wrapped_key_hex,
        ..
    } = &item.payload
    else {
        bail!("Item is not a binary file blob");
    };

    let raw = std::fs::read(blob_path)
        .with_context(|| format!("Failed to read blob file {blob_path}"))?;

    if *is_encrypted {
        let wk_hex = wrapped_key_hex
            .as_deref()
            .context("Encrypted blob is missing wrapped per-file key")?;
        let wk = hex::decode(wk_hex)?;
        let bag = load_cached_unlocked_keybag(Path::new(vault_path), password)?;
        return bag.decrypt_file_blob(
            &raw,
            &wk,
            *protection_class,
            if item.size_bytes > 0 {
                Some(item.size_bytes)
            } else {
                None
            },
        );
    }

    Ok(raw)
}

/// Scans an HEIC/HEIF container for the largest embedded JPEG preview stream (`FF D8 FF` .. `FF D9`).
/// Used as a pure-Rust fallback when Windows HEIF Video/Image Extensions are not installed.
pub fn extract_embedded_jpeg_from_heic(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut best: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if bytes[i] == 0xFF
            && bytes[i + 1] == 0xD8
            && bytes[i + 2] == 0xFF
            && matches!(bytes[i + 3], 0xE0 | 0xE1 | 0xDB | 0xEE)
        {
            let start = i;
            let mut j = i + 4;
            while j + 1 < bytes.len() {
                if bytes[j] == 0xFF && bytes[j + 1] == 0xD9 {
                    let end = j + 2;
                    let len = end - start;
                    if len >= 512 && best.as_ref().map(|b| len > b.len()).unwrap_or(true) {
                        best = Some(bytes[start..end].to_vec());
                    }
                    i = end;
                    break;
                }
                j += 1;
            }
            if j + 1 >= bytes.len() {
                break;
            }
            continue;
        }
        i += 1;
    }
    best
}

fn encode_rgb8_as_png(width: u32, height: u32, rgb: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgb).ok()?;
    }
    Some(out)
}

#[derive(Clone, Copy)]
enum IthmbFormat {
    Rgb565,
    Bgra8888,
}

fn detect_ithmb_geometry(bytes: &[u8], file_hint: &str) -> Option<(usize, usize, IthmbFormat)> {
    const COMMON_DIMS: &[(usize, usize)] = &[
        (336, 336),
        (320, 320),
        (256, 256),
        (240, 240),
        (160, 160),
        (158, 158),
        (120, 120),
        (75, 75),
        (64, 64),
        (32, 32),
    ];

    let hint_lower = file_hint.to_ascii_lowercase();
    let mut candidates: Vec<(usize, usize)> = COMMON_DIMS.to_vec();
    // Prefer geometry mentioned in filename/hint (e.g. `3303.ithmb` or `160x160`)
    if let Some((a, b)) = hint_lower.split_once('x') {
        let w_digits: String = a.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
        let h_digits: String = b.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let (Ok(w), Ok(h)) = (w_digits.parse::<usize>(), h_digits.parse::<usize>()) {
            if (16..=1024).contains(&w) && (16..=1024).contains(&h) {
                candidates.insert(0, (w, h));
            }
        }
    }

    for &(w, h) in &candidates {
        let slot_565 = w * h * 2;
        if bytes.len() >= slot_565 && bytes.len() % slot_565 == 0 {
            return Some((w, h, IthmbFormat::Rgb565));
        }
        let slot_bgra = w * h * 4;
        if bytes.len() >= slot_bgra && bytes.len() % slot_bgra == 0 {
            return Some((w, h, IthmbFormat::Bgra8888));
        }
    }

    // Check relaxed match when trailing padding exists
    for &(w, h) in &candidates {
        let slot_565 = w * h * 2;
        if bytes.len() >= slot_565 && bytes.len() >= 1024 {
            return Some((w, h, IthmbFormat::Rgb565));
        }
    }
    None
}

fn decode_ithmb_slot_rgb8(slot: &[u8], w: usize, h: usize, fmt: IthmbFormat) -> Option<Vec<u8>> {
    let mut non_zero = false;
    let mut non_ff = false;
    for &b in slot.iter().step_by(7) {
        if b != 0 {
            non_zero = true;
        }
        if b != 0xFF {
            non_ff = true;
        }
        if non_zero && non_ff {
            break;
        }
    }
    if !non_zero || !non_ff {
        return None;
    }

    let mut rgb = vec![0u8; w * h * 3];
    match fmt {
        IthmbFormat::Rgb565 => {
            for i in 0..(w * h) {
                let lo = slot[i * 2] as u16;
                let hi = slot[i * 2 + 1] as u16;
                let px = lo | (hi << 8);
                let r5 = ((px >> 11) & 0x1F) as u8;
                let g6 = ((px >> 5) & 0x3F) as u8;
                let b5 = (px & 0x1F) as u8;
                rgb[i * 3] = (r5 << 3) | (r5 >> 2);
                rgb[i * 3 + 1] = (g6 << 2) | (g6 >> 4);
                rgb[i * 3 + 2] = (b5 << 3) | (b5 >> 2);
            }
        }
        IthmbFormat::Bgra8888 => {
            for i in 0..(w * h) {
                rgb[i * 3] = slot[i * 4 + 2];
                rgb[i * 3 + 1] = slot[i * 4 + 1];
                rgb[i * 3 + 2] = slot[i * 4];
            }
        }
    }
    Some(rgb)
}

fn decode_ithmb_raw_rgb_frames(
    bytes: &[u8],
    file_hint: &str,
    max_frames: usize,
) -> Option<(usize, usize, Vec<Vec<u8>>)> {
    let (w, h, fmt) = detect_ithmb_geometry(bytes, file_hint)?;
    let bpp = match fmt {
        IthmbFormat::Rgb565 => 2,
        IthmbFormat::Bgra8888 => 4,
    };
    let slot_size = w * h * bpp;
    let total_slots = bytes.len() / slot_size;
    let mut frames = Vec::new();
    for s in 0..total_slots {
        if frames.len() >= max_frames {
            break;
        }
        let start = s * slot_size;
        if let Some(rgb) = decode_ithmb_slot_rgb8(&bytes[start..start + slot_size], w, h, fmt) {
            frames.push(rgb);
        }
    }
    if frames.is_empty() {
        return None;
    }
    Some((w, h, frames))
}

/// Decodes frames from an Apple `.ithmb` thumbnail pack into standalone PNG byte buffers.
/// Checks embedded JPEG/PNG streams first (bounded window to avoid O(N^2) scans on huge raw pixel packs),
/// then falls back to RGB565 / BGRA8888 slot unpacking.
pub fn decode_ithmb_frames_as_png(bytes: &[u8], file_hint: &str, max_frames: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    const MAX_STREAM_SCAN_BYTES: usize = 16 * 1024 * 1024;
    const MAX_SINGLE_THUMB_BYTES: usize = 2 * 1024 * 1024;
    let scan_limit = bytes.len().min(MAX_STREAM_SCAN_BYTES);

    // 1. Check embedded PNGs
    let mut i = 0usize;
    while i + 8 < scan_limit && out.len() < max_frames {
        if bytes[i] == 0x89
            && bytes[i..].starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        {
            let window_end = (i + MAX_SINGLE_THUMB_BYTES).min(bytes.len());
            if let Some(rel_end) = bytes[i..window_end]
                .windows(8)
                .position(|w| w == b"IEND\xAE\x42\x60\x82")
            {
                let end = i + rel_end + 8;
                out.push(bytes[i..end].to_vec());
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if !out.is_empty() {
        return out;
    }

    // 2. Check embedded JPEGs
    let mut j = 0usize;
    while j + 4 < scan_limit && out.len() < max_frames {
        if bytes[j] == 0xFF
            && bytes[j + 1] == 0xD8
            && bytes[j + 2] == 0xFF
            && matches!(bytes[j + 3], 0xE0 | 0xE1 | 0xDB)
        {
            let window_end = (j + MAX_SINGLE_THUMB_BYTES).min(bytes.len());
            if let Some(rel_end) = bytes[j + 4..window_end]
                .windows(2)
                .position(|w| w == [0xFF, 0xD9])
            {
                let end = j + 4 + rel_end + 2;
                if end - j >= 512 {
                    out.push(bytes[j..end].to_vec());
                }
                j = end;
                continue;
            }
        }
        j += 1;
    }
    if !out.is_empty() {
        return out;
    }

    // 3. Unpack raw RGB565 / BGRA8888 thumbnail slots into PNG
    if let Some((w, h, frames)) = decode_ithmb_raw_rgb_frames(bytes, file_hint, max_frames) {
        for rgb in frames {
            if let Some(png_bytes) = encode_rgb8_as_png(w as u32, h as u32, &rgb) {
                out.push(png_bytes);
            }
        }
    }

    out
}

/// Renders up to 12 decoded `.ithmb` thumbnail frames into a single 4-column RGB8 contact sheet PNG
/// so users can preview thumbnail packs immediately inside the UI.
pub fn render_ithmb_contact_sheet_png(bytes: &[u8], file_hint: &str) -> Option<Vec<u8>> {
    // If the file directly embeds a JPEG or PNG stream, return that first frame
    let embedded = decode_ithmb_frames_as_png(bytes, file_hint, 1);
    if let Some(first) = embedded.first() {
        if first.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
            return Some(first.clone());
        }
    }

    let (w, h, frames) = decode_ithmb_raw_rgb_frames(bytes, file_hint, 12)?;
    let cols = frames.len().min(4);
    let rows = (frames.len() + cols - 1) / cols;
    let gap = 4usize;

    let sheet_w = cols * w + (cols + 1) * gap;
    let sheet_h = rows * h + (rows + 1) * gap;
    // Dark slate background (#0b1222)
    let mut canvas = vec![0u8; sheet_w * sheet_h * 3];
    for px in canvas.chunks_exact_mut(3) {
        px[0] = 0x0B;
        px[1] = 0x12;
        px[2] = 0x22;
    }

    for (idx, frame) in frames.iter().enumerate() {
        let col = idx % cols;
        let row = idx / cols;
        let x0 = gap + col * (w + gap);
        let y0 = gap + row * (h + gap);
        for y in 0..h {
            let src_off = y * w * 3;
            let dst_off = ((y0 + y) * sheet_w + x0) * 3;
            canvas[dst_off..dst_off + w * 3].copy_from_slice(&frame[src_off..src_off + w * 3]);
        }
    }

    encode_rgb8_as_png(sheet_w as u32, sheet_h as u32, &canvas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_extensionless_zip_and_salvages_truncated_central_directory() {
        // Build a real in-memory ZIP archive with 2 files
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("secret_notes/passwords.txt", opts).unwrap();
            zw.write_all(b"my-recovered-iphone-13-pro-max-secret-content")
                .unwrap();
            zw.start_file("photos/receipt.txt", opts).unwrap();
            zw.write_all(b"invoice-total-499").unwrap();
            zw.finish().unwrap();
        }

        // 1. Magic-byte detection even on extensionless cache filename!
        let class = classify_file_bytes(&buf[..64.min(buf.len())], "Library/Caches/9f81a2b3c4d5")
            .expect("should classify magic bytes");
        assert_eq!(class.category, DataCategory::ZipAndArchive);
        assert!(class.is_zip_container);

        // 2. Intact inspection
        let (entries, salvaged) = inspect_or_salvage_zip(&buf);
        assert!(!salvaged);
        assert_eq!(entries.len(), 2);

        // 3. Simulate partial overwrite / truncation destroying the Central Directory at EOF!
        let truncated_len = buf.len() - 40;
        let damaged_zip = &buf[..truncated_len];

        let (salvaged_entries, was_salvaged) = inspect_or_salvage_zip(damaged_zip);
        assert!(was_salvaged, "should engage raw Local File Header salvager");
        assert_eq!(salvaged_entries.len(), 2);
        assert_eq!(salvaged_entries[0].name, "secret_notes/passwords.txt");

        // 4. Verify raw Deflate extraction still recovers the exact file contents from the damaged ZIP!
        let extracted =
            extract_zip_member_bytes(damaged_zip, "secret_notes/passwords.txt").unwrap();
        assert_eq!(
            extracted,
            b"my-recovered-iphone-13-pro-max-secret-content"
        );
    }

    #[test]
    fn decodes_rgb565_ithmb_pack_into_valid_png() {
        let w = 64usize;
        let h = 64usize;
        let mut ithmb = Vec::with_capacity(w * h * 2 * 2);
        // Slot 0: solid cyan RGB565
        let cyan: u16 = (0u16 << 11) | (63u16 << 5) | 31u16;
        for _ in 0..(w * h) {
            ithmb.extend_from_slice(&cyan.to_le_bytes());
        }
        // Slot 1: solid orange RGB565
        let orange: u16 = (31u16 << 11) | (32u16 << 5) | 0u16;
        for _ in 0..(w * h) {
            ithmb.extend_from_slice(&orange.to_le_bytes());
        }

        let frames = decode_ithmb_frames_as_png(&ithmb, "64x64.ithmb", 10);
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with(&[0x89, 0x50, 0x4E, 0x47]));

        let sheet = render_ithmb_contact_sheet_png(&ithmb, "64x64.ithmb")
            .expect("should render contact sheet");
        assert!(sheet.starts_with(&[0x89, 0x50, 0x4E, 0x47]));
    }
}
