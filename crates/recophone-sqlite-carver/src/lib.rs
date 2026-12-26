//! Pure-Rust Binary SQLite 3 Forensic Carver & iOS Domain Decoder.
//!
//! Recovers deleted records via four non-destructive layers (NEVER checkpointing `-wal`!):
//! 1. Historical `.sqlite-wal` uncheckpointed page frames (exact pre-delete B-tree leaf cells)
//! 2. SQLite Freelist trunk & leaf pages
//! 3. B-tree Table Leaf (`0x0D`) freeblock linked lists & unallocated cell gap slack space
//! 4. iOS Soft-Deleted / Tombstone flags (`ZMARKEDFORDELETION`, `deleted_messages`, `ZTRASHEDSTATE`, `attributedBody`, gzipped Notes protobufs)

use flate2::read::GzDecoder;
use recophone_manifest::LoadedVaultVfs;
use recophone_types::{
    DataCategory, DiscoveredVault, RecoveredItem, RecoveredPayload, RecoveryOrigin, VfsEntry,
};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

/// Apple CoreData / Cocoa epoch offset (`2001-01-01 00:00:00 UTC` vs `1970-01-01 00:00:00 UTC`).
pub const APPLE_EPOCH_OFFSET: i64 = 978_307_200;

/// Converts an iOS Cocoa / CoreData timestamp (seconds, microseconds, or nanoseconds since 2001-01-01) to Unix epoch seconds.
pub fn apple_ts_to_unix(raw: f64) -> Option<i64> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    let secs_since_2001 = if raw > 1e14 {
        // Nanoseconds since 2001 (e.g. modern sms.db `date`)
        (raw / 1e9) as i64
    } else if raw > 1e11 {
        // Microseconds (e.g. Safari WebKit or milliseconds)
        (raw / 1e6) as i64
    } else {
        raw as i64
    };

    let unix = secs_since_2001 + APPLE_EPOCH_OFFSET;
    if (946_684_800..=4_102_444_800).contains(&unix) {
        Some(unix)
    } else if (946_684_800..=4_102_444_800).contains(&(raw as i64)) {
        // Already Unix seconds
        Some(raw as i64)
    } else {
        None
    }
}

/// Decoded SQLite cell value from raw binary B-tree page parsing.
#[derive(Debug, Clone, PartialEq)]
pub enum RawSqlValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl RawSqlValue {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(i) => Some(*i as f64),
            _ => None,
        }
    }
}

/// A single raw record reconstructed from a WAL frame, freelist page, or leaf-page freeblock/slack.
#[derive(Debug, Clone)]
pub struct CarvedRawRecord {
    pub origin: RecoveryOrigin,
    pub location_info: String,
    pub rowid: Option<i64>,
    pub columns: Vec<RawSqlValue>,
    pub extracted_texts: Vec<String>,
}

/// Reads a SQLite big-endian variable-length integer (up to 9 bytes), returning `(value, bytes_consumed)`.
pub fn read_sqlite_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for (i, &b) in buf.iter().take(8).enumerate() {
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    if buf.len() >= 9 {
        val = (val << 8) | (buf[8] as u64);
        Some((val, 9))
    } else {
        None
    }
}

/// Parses a SQLite record payload (`[header_size: varint, serial_types..., values...]`).
pub fn decode_sqlite_record_payload(payload: &[u8]) -> Option<Vec<RawSqlValue>> {
    let (hdr_len_u64, mut pos) = read_sqlite_varint(payload)?;
    let hdr_len = hdr_len_u64 as usize;
    if hdr_len < pos || hdr_len > payload.len() || hdr_len > 512 {
        return None;
    }

    let mut serial_types = Vec::with_capacity(16);
    while pos < hdr_len {
        let (st, used) = read_sqlite_varint(&payload[pos..hdr_len])?;
        pos += used;
        serial_types.push(st);
        if serial_types.len() > 200 {
            return None;
        }
    }
    if serial_types.is_empty() {
        return None;
    }

    let mut data_pos = hdr_len;
    let mut cols = Vec::with_capacity(serial_types.len());

    for st in serial_types {
        match st {
            0 => cols.push(RawSqlValue::Null),
            1 => {
                if data_pos + 1 > payload.len() {
                    return None;
                }
                cols.push(RawSqlValue::Int(payload[data_pos] as i8 as i64));
                data_pos += 1;
            }
            2 => {
                if data_pos + 2 > payload.len() {
                    return None;
                }
                let v = i16::from_be_bytes([payload[data_pos], payload[data_pos + 1]]) as i64;
                cols.push(RawSqlValue::Int(v));
                data_pos += 2;
            }
            3 => {
                if data_pos + 3 > payload.len() {
                    return None;
                }
                let raw = ((payload[data_pos] as i32) << 24
                    | (payload[data_pos + 1] as i32) << 16
                    | (payload[data_pos + 2] as i32) << 8)
                    >> 8;
                cols.push(RawSqlValue::Int(raw as i64));
                data_pos += 3;
            }
            4 => {
                if data_pos + 4 > payload.len() {
                    return None;
                }
                let v = i32::from_be_bytes(payload[data_pos..data_pos + 4].try_into().unwrap())
                    as i64;
                cols.push(RawSqlValue::Int(v));
                data_pos += 4;
            }
            5 => {
                if data_pos + 6 > payload.len() {
                    return None;
                }
                let mut b = [0u8; 8];
                b[2..8].copy_from_slice(&payload[data_pos..data_pos + 6]);
                let raw = (i64::from_be_bytes(b) << 16) >> 16;
                cols.push(RawSqlValue::Int(raw));
                data_pos += 6;
            }
            6 => {
                if data_pos + 8 > payload.len() {
                    return None;
                }
                let v = i64::from_be_bytes(payload[data_pos..data_pos + 8].try_into().unwrap());
                cols.push(RawSqlValue::Int(v));
                data_pos += 8;
            }
            7 => {
                if data_pos + 8 > payload.len() {
                    return None;
                }
                let v = f64::from_be_bytes(payload[data_pos..data_pos + 8].try_into().unwrap());
                cols.push(RawSqlValue::Float(v));
                data_pos += 8;
            }
            8 => cols.push(RawSqlValue::Int(0)),
            9 => cols.push(RawSqlValue::Int(1)),
            10 | 11 => return None, // Reserved internal SQLite types
            n if n >= 12 && n % 2 == 0 => {
                let len = ((n - 12) / 2) as usize;
                if data_pos + len > payload.len() {
                    return None;
                }
                cols.push(RawSqlValue::Blob(payload[data_pos..data_pos + len].to_vec()));
                data_pos += len;
            }
            n if n >= 13 && n % 2 == 1 => {
                let len = ((n - 13) / 2) as usize;
                if data_pos + len > payload.len() {
                    return None;
                }
                let s = std::str::from_utf8(&payload[data_pos..data_pos + len]).ok()?;
                cols.push(RawSqlValue::Text(s.to_string()));
                data_pos += len;
            }
            _ => return None,
        }
    }

    Some(cols)
}

/// Runs binary carving across a raw SQLite 3 database buffer and its optional `.sqlite-wal` companion buffer.
/// Extracts:
/// 1) Historical cells from `.sqlite-wal` frames (that may have been subsequently deleted!)
/// 2) Cells & slack from Freelist trunk/leaf pages
/// 3) Deleted records from Freeblocks & unallocated cell slack inside active Table B-tree Leaf (`0x0D`) pages.
pub fn carve_sqlite_binary(db_bytes: &[u8], wal_bytes: Option<&[u8]>) -> Vec<CarvedRawRecord> {
    let mut results = Vec::new();
    if db_bytes.len() < 100 || !db_bytes.starts_with(b"SQLite format 3\0") {
        return results;
    }

    let mut page_size = u16::from_be_bytes([db_bytes[16], db_bytes[17]]) as usize;
    if page_size == 1 {
        page_size = 65536;
    }
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return results;
    }
    let reserved = db_bytes[20] as usize;
    let usable_size = page_size.saturating_sub(reserved);
    let total_pages = db_bytes.len() / page_size;

    // Collect freelist page numbers (1-indexed)
    let mut freelist_pages = HashSet::new();
    let mut trunk_pg = u32::from_be_bytes(db_bytes[32..36].try_into().unwrap()) as usize;
    let mut guard = 0usize;
    while trunk_pg >= 1 && trunk_pg <= total_pages && guard < 10_000 {
        guard += 1;
        freelist_pages.insert(trunk_pg);
        let pg_off = (trunk_pg - 1) * page_size;
        let pg = &db_bytes[pg_off..pg_off + page_size];
        let next_trunk = u32::from_be_bytes(pg[0..4].try_into().unwrap()) as usize;
        let leaf_count = (u32::from_be_bytes(pg[4..8].try_into().unwrap()) as usize)
            .min((usable_size.saturating_sub(8)) / 4);
        for i in 0..leaf_count {
            let off = 8 + i * 4;
            if off + 4 <= pg.len() {
                let leaf_pg = u32::from_be_bytes(pg[off..off + 4].try_into().unwrap()) as usize;
                if leaf_pg >= 1 && leaf_pg <= total_pages {
                    freelist_pages.insert(leaf_pg);
                }
            }
        }
        trunk_pg = next_trunk;
    }

    // Track fingerprints of active live cells in the latest version of every page so we don't emit live cells as "deleted"!
    // First determine the latest bytes for each page (accounting for WAL latest frame per page if WAL exists).
    let mut latest_wal_frame_for_page: HashMap<u32, &[u8]> = HashMap::new();
    let mut all_wal_frames: Vec<(usize, u32, &[u8])> = Vec::new();

    if let Some(wal) = wal_bytes {
        if wal.len() >= 32 {
            let magic = u32::from_be_bytes(wal[0..4].try_into().unwrap());
            let wal_pg_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
            if (magic == 0x377f_0682 || magic == 0x377f_0683) && wal_pg_size == page_size {
                let frame_stride = 24 + page_size;
                let mut f_off = 32usize;
                let mut frame_idx = 0usize;
                while f_off + frame_stride <= wal.len() {
                    let pg_no = u32::from_be_bytes(wal[f_off..f_off + 4].try_into().unwrap());
                    let pg_slice = &wal[f_off + 24..f_off + 24 + page_size];
                    if pg_no >= 1 {
                        latest_wal_frame_for_page.insert(pg_no, pg_slice);
                        all_wal_frames.push((frame_idx, pg_no, pg_slice));
                    }
                    f_off += frame_stride;
                    frame_idx += 1;
                }
            }
        }
    }

    let mut active_live_fingerprints = HashSet::new();
    let max_pg_no = (total_pages as u32).max(
        latest_wal_frame_for_page
            .keys()
            .copied()
            .max()
            .unwrap_or(0),
    );

    for pg_no in 1..=max_pg_no {
        if freelist_pages.contains(&(pg_no as usize)) {
            continue;
        }
        let pg_slice = if let Some(wal_pg) = latest_wal_frame_for_page.get(&pg_no) {
            *wal_pg
        } else if (pg_no as usize) <= total_pages {
            let off = ((pg_no as usize) - 1) * page_size;
            &db_bytes[off..off + page_size]
        } else {
            continue;
        };

        let hdr_off = if pg_no == 1 { 100 } else { 0 };
        for (_, cols) in parse_active_table_leaf_cells(pg_slice, hdr_off, usable_size) {
            active_live_fingerprints.insert(fingerprint_columns(&cols));
        }
    }

    let mut emitted_fingerprints = HashSet::new();

    // 1. Scan ALL historical WAL frames: any active cell in an older WAL frame that is NOT in `active_live_fingerprints`
    // was DELETED in a later WAL transaction! Plus carve freeblocks/slack inside WAL frames!
    for (frame_idx, pg_no, pg_slice) in &all_wal_frames {
        let hdr_off = if *pg_no == 1 { 100 } else { 0 };
        for (rowid, cols) in parse_active_table_leaf_cells(pg_slice, hdr_off, usable_size) {
            let fp = fingerprint_columns(&cols);
            if !active_live_fingerprints.contains(&fp) && emitted_fingerprints.insert(fp) {
                let texts = collect_meaningful_texts(&cols);
                if !texts.is_empty() {
                    results.push(CarvedRawRecord {
                        origin: RecoveryOrigin::SqliteWalCarved,
                        location_info: format!("WAL frame #{frame_idx} (page {pg_no})"),
                        rowid: Some(rowid),
                        columns: cols,
                        extracted_texts: texts,
                    });
                }
            }
        }

        // Also carve freeblocks & slack inside this WAL frame
        carve_page_freeblocks_and_slack(
            pg_slice,
            hdr_off,
            usable_size,
            RecoveryOrigin::SqliteWalCarved,
            &format!("WAL frame #{frame_idx} slack (page {pg_no})"),
            &active_live_fingerprints,
            &mut emitted_fingerprints,
            &mut results,
        );
    }

    // 2. Scan main database pages (both active pages for deleted freeblocks/slack + pre-WAL versions, and freelist pages!)
    for pg_idx in 0..total_pages {
        let pg_no = (pg_idx + 1) as u32;
        let off = pg_idx * page_size;
        let pg_slice = &db_bytes[off..off + page_size];
        let hdr_off = if pg_no == 1 { 100 } else { 0 };
        let is_free_pg = freelist_pages.contains(&(pg_no as usize));

        // If a page was superseded in the WAL (meaning main DB still holds the pre-checkpoint page!),
        // or if the page is on the freelist, its intact 0x0D cells are deleted/historical records!
        if is_free_pg || latest_wal_frame_for_page.contains_key(&pg_no) {
            let origin = if is_free_pg {
                RecoveryOrigin::SqliteFreelistCarved
            } else {
                RecoveryOrigin::SqliteWalCarved
            };
            for (rowid, cols) in parse_active_table_leaf_cells(pg_slice, hdr_off, usable_size) {
                let fp = fingerprint_columns(&cols);
                if !active_live_fingerprints.contains(&fp) && emitted_fingerprints.insert(fp) {
                    let texts = collect_meaningful_texts(&cols);
                    if !texts.is_empty() {
                        results.push(CarvedRawRecord {
                            origin,
                            location_info: if is_free_pg {
                                format!("Freelist page {pg_no}")
                            } else {
                                format!("Pre-checkpoint DB page {pg_no}")
                            },
                            rowid: Some(rowid),
                            columns: cols,
                            extracted_texts: texts,
                        });
                    }
                }
            }
        }

        // Carve freeblocks and unallocated slack on every Table Leaf page (and raw scan on freelist pages)
        if is_free_pg {
            carve_raw_unallocated_slice(
                pg_slice,
                RecoveryOrigin::SqliteFreelistCarved,
                &format!("Freelist page {pg_no}"),
                &active_live_fingerprints,
                &mut emitted_fingerprints,
                &mut results,
            );
        } else {
            carve_page_freeblocks_and_slack(
                pg_slice,
                hdr_off,
                usable_size,
                RecoveryOrigin::SqliteFreelistCarved,
                &format!("B-tree leaf page {pg_no}"),
                &active_live_fingerprints,
                &mut emitted_fingerprints,
                &mut results,
            );
        }
    }

    results
}

fn parse_active_table_leaf_cells(
    page: &[u8],
    hdr_off: usize,
    usable_size: usize,
) -> Vec<(i64, Vec<RawSqlValue>)> {
    let mut out = Vec::new();
    if hdr_off + 8 > page.len() || page[hdr_off] != 0x0D {
        return out;
    }

    let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;
    let ptr_end = hdr_off + 8 + cell_count * 2;
    if ptr_end > usable_size || usable_size > page.len() {
        return out;
    }

    for i in 0..cell_count {
        let p_off = hdr_off + 8 + i * 2;
        let cell_off = u16::from_be_bytes([page[p_off], page[p_off + 1]]) as usize;
        if cell_off < ptr_end || cell_off >= usable_size {
            continue;
        }
        let slice = &page[cell_off..usable_size];
        let Some((payload_len, v1)) = read_sqlite_varint(slice) else {
            continue;
        };
        let Some((rowid_u64, v2)) = read_sqlite_varint(&slice[v1..]) else {
            continue;
        };
        let rec_start = v1 + v2;
        let avail = slice.len().saturating_sub(rec_start);
        let rec_len = (payload_len as usize).min(avail);
        if rec_len < 2 {
            continue;
        }
        if let Some(cols) = decode_sqlite_record_payload(&slice[rec_start..rec_start + rec_len]) {
            out.push((rowid_u64 as i64, cols));
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn carve_page_freeblocks_and_slack(
    page: &[u8],
    hdr_off: usize,
    usable_size: usize,
    origin: RecoveryOrigin,
    label: &str,
    active_fps: &HashSet<[u8; 16]>,
    emitted_fps: &mut HashSet<[u8; 16]>,
    results: &mut Vec<CarvedRawRecord>,
) {
    if hdr_off + 8 > page.len() || page[hdr_off] != 0x0D || usable_size > page.len() {
        return;
    }

    let mut fb_off = u16::from_be_bytes([page[hdr_off + 1], page[hdr_off + 2]]) as usize;
    let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;
    let content_start_raw = u16::from_be_bytes([page[hdr_off + 5], page[hdr_off + 6]]) as usize;
    let content_start = if content_start_raw == 0 {
        65536.min(usable_size)
    } else {
        content_start_raw.min(usable_size)
    };
    let ptr_end = hdr_off + 8 + cell_count * 2;

    // A) Carve unallocated gap between cell pointer array and cell content start
    if content_start > ptr_end && (content_start - ptr_end) >= 8 {
        carve_raw_unallocated_slice(
            &page[ptr_end..content_start],
            origin,
            &format!("{label} unallocated gap"),
            active_fps,
            emitted_fps,
            results,
        );
    }

    // B) Walk freeblock linked list inside cell content area
    let mut guard = 0usize;
    while fb_off >= hdr_off + 8 && fb_off + 4 <= usable_size && guard < 1024 {
        guard += 1;
        let next_fb = u16::from_be_bytes([page[fb_off], page[fb_off + 1]]) as usize;
        let fb_size = u16::from_be_bytes([page[fb_off + 2], page[fb_off + 3]]) as usize;
        if fb_size >= 6 && fb_off + fb_size <= usable_size {
            // Bytes 0..4 of the freeblock overwrote payload_len/rowid, while bytes 4..fb_size often hold the intact record header & columns!
            carve_raw_unallocated_slice(
                &page[fb_off + 4..fb_off + fb_size],
                origin,
                &format!("{label} freeblock@{fb_off}"),
                active_fps,
                emitted_fps,
                results,
            );
        }
        if next_fb <= fb_off {
            break;
        }
        fb_off = next_fb;
    }
}

/// Scans an unallocated byte region (freeblock interior, unallocated cell gap, or freelist page)
/// for valid SQLite record payloads, gzipped Apple Notes protobufs (`1F 8B 08`), or surviving printable UTF-8 text runs.
fn carve_raw_unallocated_slice(
    region: &[u8],
    origin: RecoveryOrigin,
    label: &str,
    active_fps: &HashSet<[u8; 16]>,
    emitted_fps: &mut HashSet<[u8; 16]>,
    results: &mut Vec<CarvedRawRecord>,
) {
    if region.iter().all(|&b| b == 0) {
        return;
    }

    let mut pos = 0usize;
    let mut carved_any_structured = false;

    // Pass 1: Heuristic SQLite record-header carving
    while pos + 5 < region.len() {
        let sub = &region[pos..];
        if let Some(cols) = try_carve_record_at(sub) {
            let texts = collect_meaningful_texts(&cols);
            if !texts.is_empty() {
                let fp = fingerprint_columns(&cols);
                if !active_fps.contains(&fp) && emitted_fps.insert(fp) {
                    results.push(CarvedRawRecord {
                        origin,
                        location_info: label.to_string(),
                        rowid: None,
                        columns: cols,
                        extracted_texts: texts,
                    });
                    carved_any_structured = true;
                    pos += 8;
                    continue;
                }
            }
        }
        pos += 1;
    }

    // Pass 2: Check for gzipped Apple Notes Protobuf (`1F 8B 08 00`) inside freeblocks/slack
    if let Some(gz_idx) = region.windows(4).position(|w| w == [0x1F, 0x8B, 0x08, 0x00]) {
        if let Some(note_text) = decode_apple_note_gzip_protobuf(&region[gz_idx..]) {
            let cols = vec![RawSqlValue::Text(note_text.clone())];
            let fp = fingerprint_columns(&cols);
            if !active_fps.contains(&fp) && emitted_fps.insert(fp) {
                results.push(CarvedRawRecord {
                    origin,
                    location_info: format!("{label} (carved gzipped Note protobuf)"),
                    rowid: None,
                    columns: cols,
                    extracted_texts: vec![note_text],
                });
                return;
            }
        }
    }

    // Pass 3: Fallback UTF-8 string salvager if the SQLite serial-type header was overwritten by the 4-byte freeblock pointer!
    if !carved_any_structured {
        for s in extract_printable_utf8_runs(region, 8) {
            let cols = vec![RawSqlValue::Text(s.clone())];
            let fp = fingerprint_columns(&cols);
            if !active_fps.contains(&fp) && emitted_fps.insert(fp) {
                results.push(CarvedRawRecord {
                    origin,
                    location_info: format!("{label} (raw text slack)"),
                    rowid: None,
                    columns: cols,
                    extracted_texts: vec![s],
                });
            }
        }
    }
}

fn try_carve_record_at(sub: &[u8]) -> Option<Vec<RawSqlValue>> {
    let (hdr_len_u64, v_used) = read_sqlite_varint(sub)?;
    let hdr_len = hdr_len_u64 as usize;
    // Valid SQLite record headers in iOS tables typically have 2..120 columns -> hdr_len in 3..140
    if !(3..=160).contains(&hdr_len) || v_used >= hdr_len || hdr_len >= sub.len() {
        return None;
    }

    let cols = decode_sqlite_record_payload(sub)?;
    if cols.len() < 2 {
        return None;
    }

    // Require at least one non-trivial clean UTF-8 text column (or gzipped Note blob) to eliminate random byte false positives
    let has_good_content = cols.iter().any(|c| match c {
        RawSqlValue::Text(s) => is_plausible_human_text(s),
        RawSqlValue::Blob(b) => b.starts_with(&[0x1F, 0x8B, 0x08]),
        _ => false,
    });

    if has_good_content { Some(cols) } else { None }
}

fn collect_meaningful_texts(cols: &[RawSqlValue]) -> Vec<String> {
    let mut out = Vec::new();
    for col in cols {
        match col {
            RawSqlValue::Text(s) => {
                let trimmed = s.trim();
                if is_plausible_human_text(trimmed) {
                    out.push(trimmed.to_string());
                }
            }
            RawSqlValue::Blob(b) => {
                if b.starts_with(&[0x1F, 0x8B, 0x08]) {
                    if let Some(note) = decode_apple_note_gzip_protobuf(b) {
                        out.push(note);
                    }
                } else if let Some(attr) = extract_ios_attributed_body_text(b) {
                    out.push(attr);
                }
            }
            _ => {}
        }
    }
    out
}

fn is_plausible_human_text(s: &str) -> bool {
    let char_count = s.chars().count();
    if !(3..=50_000).contains(&char_count) {
        return false;
    }
    let bad_ctrl = s
        .chars()
        .filter(|&c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    if bad_ctrl > 0 {
        return false;
    }
    let alnum = s.chars().filter(|c| c.is_alphanumeric()).count();
    alnum >= 2 && (alnum * 4 >= char_count)
}

fn extract_printable_utf8_runs(buf: &[u8], min_len: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = Vec::new();

    for &b in buf {
        if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\t') || b >= 0xC2 {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    let t = s.trim();
                    if is_plausible_human_text(t) && t.len() >= min_len {
                        runs.push(t.to_string());
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&cur) {
            let t = s.trim();
            if is_plausible_human_text(t) && t.len() >= min_len {
                runs.push(t.to_string());
            }
        }
    }
    runs
}

fn fingerprint_columns(cols: &[RawSqlValue]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for c in cols {
        match c {
            RawSqlValue::Null => hasher.update([0]),
            RawSqlValue::Int(i) => {
                hasher.update([1]);
                hasher.update(i.to_be_bytes());
            }
            RawSqlValue::Float(f) => {
                hasher.update([2]);
                hasher.update(f.to_bits().to_be_bytes());
            }
            RawSqlValue::Text(s) => {
                hasher.update([3]);
                hasher.update(s.trim().as_bytes());
            }
            RawSqlValue::Blob(b) => {
                hasher.update([4]);
                hasher.update(b);
            }
        }
    }
    let digest = hasher.finalize();
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&digest[..16]);
    fp
}

/// Decodes iOS 16–18+ `sms.db -> message.attributedBody` (`typedstream` `NSAttributedString`),
/// where iOS stores message text after `NSString` `+` length marker when `message.text` is NULL!
pub fn extract_ios_attributed_body_text(blob: &[u8]) -> Option<String> {
    if !blob.windows(8).any(|w| w == b"NSString") {
        return None;
    }
    // In Apple typedstream format, after "NSString", marker `[0x01, 0x94, 0x84, 0x01, 0x2B ('+')]` precedes length + UTF-8 bytes
    if let Some(plus_idx) = blob.windows(2).position(|w| w == [0x01, b'+']) {
        let after = &blob[plus_idx + 2..];
        if !after.is_empty() {
            let (str_len, l_bytes) = if after[0] == 0x81 && after.len() >= 3 {
                (u16::from_le_bytes([after[1], after[2]]) as usize, 3)
            } else if after[0] < 0x80 {
                (after[0] as usize, 1)
            } else {
                (0, 0)
            };
            if str_len > 0 && l_bytes + str_len <= after.len() {
                if let Ok(s) = std::str::from_utf8(&after[l_bytes..l_bytes + str_len]) {
                    let clean = s.trim();
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }

    // Fallback: grab longest readable string between NSString and NSDictionary
    extract_printable_utf8_runs(blob, 4)
        .into_iter()
        .filter(|s| {
            !matches!(
                s.as_str(),
                "streamtyped"
                    | "NSAttributedString"
                    | "NSObject"
                    | "NSString"
                    | "NSDictionary"
                    | "NSNumber"
                    | "NSValue"
                    | "__kIMMessagePartAttributeName"
            )
        })
        .max_by_key(|s| s.len())
}

/// Decompresses Apple Notes `ZICNOTEDATA.ZDATA` gzipped Protobuf and extracts the clean note text!
pub fn decode_apple_note_gzip_protobuf(blob: &[u8]) -> Option<String> {
    if !blob.starts_with(&[0x1F, 0x8B, 0x08]) {
        return None;
    }
    let mut gz = GzDecoder::new(blob);
    let mut decompressed = Vec::new();
    let _ = gz.read_to_end(&mut decompressed);
    if decompressed.is_empty() {
        return None;
    }

    // In Apple Notes Document Protobuf: field 2 (0x12) -> Note (0x1A) -> field 2 (0x12, wire type 2 length-delimited UTF-8 note text)
    let runs = extract_printable_utf8_runs(&decompressed, 4);
    let joined: Vec<String> = runs
        .into_iter()
        .filter(|s| !s.starts_with("com.apple.notes"))
        .collect();
    if joined.is_empty() {
        None
    } else {
        Some(joined.join("\n"))
    }
}

/// Scans all key iOS SQLite databases inside a `LoadedVaultVfs` (both active/soft-deleted rows AND raw binary WAL + freelist/slack carved rows!).
pub fn scan_vault_sqlite_databases(
    vault_meta: &DiscoveredVault,
    vfs: &LoadedVaultVfs,
    include_active_rows: bool,
) -> Vec<RecoveredItem> {
    let mut items = Vec::new();

    // Index companion `-wal` entries by `(domain, base_sqlite_relative_path)` so we NEVER lose uncheckpointed WAL frames!
    let mut wal_lookup: HashMap<(String, String), &VfsEntry> = HashMap::new();
    for e in &vfs.entries {
        if e.is_regular_file() && e.exists_on_disk && e.relative_path.ends_with("-wal") {
            let base = e.relative_path.trim_end_matches("-wal").to_string();
            wal_lookup.insert((e.domain.clone(), base), e);
        }
    }

    let vault_label = format!(
        "{} ({})",
        vault_meta.friendly_model.as_deref().unwrap_or("iOS Vault"),
        vault_meta.source_kind.label()
    );

    for entry in &vfs.entries {
        if !entry.is_regular_file() || !entry.exists_on_disk || entry.size < 100 {
            continue;
        }
        if entry.relative_path.ends_with("-wal") || entry.relative_path.ends_with("-shm") {
            continue;
        }

        let target_kind = match classify_target_ios_db(&entry.domain, &entry.relative_path) {
            Some(k) => k,
            None => {
                // Support interrupted / manifest-less shard blobs: sniff SQLite header & schema names!
                let Ok(prefix) = vfs.read_entry_prefix(entry, 16) else {
                    continue;
                };
                if &prefix != b"SQLite format 3\0" {
                    continue;
                }
                let Ok(raw_peek) = vfs.read_entry_bytes(entry) else {
                    continue;
                };
                let Some(sniffed) = sniff_ios_db_from_schema_bytes(&raw_peek) else {
                    continue;
                };
                sniffed
            }
        };

        let Ok(db_bytes) = vfs.read_entry_bytes(entry) else {
            continue;
        };
        if !db_bytes.starts_with(b"SQLite format 3\0") {
            continue;
        }

        let wal_bytes = wal_lookup
            .get(&(entry.domain.clone(), entry.relative_path.clone()))
            .and_then(|we| vfs.read_entry_bytes(we).ok());

        // 1. Structured queries on active & soft-deleted iOS rows (opened on an ISOLATED temp copy WITHOUT `-wal` so we never checkpoint `-wal`,
        // OR if `-wal` exists we copy BOTH `.sqlite` + `.sqlite-wal` to temp for active view AFTER binary carving has already read raw bytes!)
        let carved_raw = carve_sqlite_binary(&db_bytes, wal_bytes.as_deref());

        // Collect active/soft-deleted records from an isolated read-only temp copy
        let mut active_text_lookup = HashSet::new();
        if let Some(conn) = open_isolated_sqlite_snapshot(&db_bytes, wal_bytes.as_deref(), &entry.file_id) {
            let structured = extract_structured_domain_rows(
                target_kind,
                &conn,
                vault_meta,
                &vault_label,
                entry,
                include_active_rows,
                &mut active_text_lookup,
            );
            items.extend(structured);
        }

        // 2. Convert binary-carved WAL & Freelist/Slack deleted records into `RecoveredItem`s!
        for (idx, carved) in carved_raw.into_iter().enumerate() {
            let combined_text = carved.extracted_texts.join(" | ");
            if combined_text.len() < 3 || active_text_lookup.contains(&combined_text) {
                continue;
            }

            let (cat, label_prefix) = target_kind.category_and_label();
            let guessed_ts = carved
                .columns
                .iter()
                .find_map(|c| c.as_f64().and_then(apple_ts_to_unix));

            let mut extra = BTreeMap::new();
            extra.insert("forensic_location".into(), carved.location_info.clone());
            if let Some(rid) = carved.rowid {
                extra.insert("carved_rowid".into(), rid.to_string());
            }
            extra.insert(
                "decoded_columns_count".into(),
                carved.columns.len().to_string(),
            );

            let snippet: String = combined_text.chars().take(90).collect();
            let confidence = match carved.origin {
                RecoveryOrigin::SqliteWalCarved => 0.96,
                RecoveryOrigin::SqliteFreelistCarved => 0.84,
                _ => 0.85,
            };

            items.push(RecoveredItem {
                id: format!("{}:carve:{}:{}", vault_meta.id, entry.file_id, idx),
                category: cat,
                origin: carved.origin,
                is_deleted_or_recovered: true,
                confidence,
                title: format!("[Deleted {label_prefix}] {snippet}"),
                subtitle: Some(format!(
                    "{} • {}",
                    carved.origin.badge_label(),
                    carved.location_info
                )),
                domain: entry.domain.clone(),
                original_path: entry.relative_path.clone(),
                size_bytes: combined_text.len() as u64,
                timestamp: guessed_ts.or(entry.mtime),
                vault_id: vault_meta.id.clone(),
                vault_label: vault_label.clone(),
                payload: RecoveredPayload::StructuredRecord {
                    db_domain: entry.domain.clone(),
                    db_path: entry.relative_path.clone(),
                    table_or_source: label_prefix.to_string(),
                    page_or_frame_info: Some(carved.location_info),
                    sender_or_author: None,
                    recipient_or_chat: None,
                    title_or_subject: Some(format!("Carved {label_prefix} Record")),
                    body_text: combined_text,
                    extra_fields: extra,
                },
            });
        }
    }

    items
}

#[derive(Debug, Clone, Copy)]
enum TargetIosDb {
    SmsMessages,
    WhatsApp,
    Telegram,
    AppleNotes,
    Contacts,
    Calendar,
    CallHistory,
    SafariHistory,
    PhotosMetadata,
    VoiceMemosDb,
    FilesAndAppDownloads,
}

impl TargetIosDb {
    fn category_and_label(&self) -> (DataCategory, &'static str) {
        match self {
            Self::SmsMessages => (DataCategory::Message, "iMessage / SMS"),
            Self::WhatsApp => (DataCategory::WhatsAppAndChat, "WhatsApp Chat"),
            Self::Telegram => (DataCategory::WhatsAppAndChat, "Telegram Chat"),
            Self::AppleNotes => (DataCategory::Note, "Apple Note"),
            Self::Contacts => (DataCategory::ContactAndCall, "Contact"),
            Self::Calendar => (DataCategory::Note, "Calendar / Reminder"),
            Self::CallHistory => (DataCategory::ContactAndCall, "Call Log"),
            Self::SafariHistory => (DataCategory::SafariAndWeb, "Safari History / Download"),
            Self::PhotosMetadata => (DataCategory::Photo, "Photo Metadata"),
            Self::VoiceMemosDb => (DataCategory::AudioAndVoiceMemo, "Voice Memo Record"),
            Self::FilesAndAppDownloads => (
                DataCategory::Document,
                "Files App / On My iPhone / App Download Record",
            ),
        }
    }
}

fn classify_target_ios_db(domain: &str, rel_path: &str) -> Option<TargetIosDb> {
    let lp = rel_path.to_ascii_lowercase();
    let ld = domain.to_ascii_lowercase();

    if lp == "library/sms/sms.db" {
        return Some(TargetIosDb::SmsMessages);
    }
    if ld.contains("net.whatsapp.whatsapp") && lp.ends_with("chatstorage.sqlite") {
        return Some(TargetIosDb::WhatsApp);
    }
    if ld.contains("telegram") && (lp.ends_with(".sqlite") || lp.ends_with("db_sqlite")) {
        return Some(TargetIosDb::Telegram);
    }
    if ld.contains("com.apple.notes") && lp.ends_with("notestore.sqlite") {
        return Some(TargetIosDb::AppleNotes);
    }
    if lp.ends_with("addressbook.sqlitedb") {
        return Some(TargetIosDb::Contacts);
    }
    if lp.ends_with("calendar.sqlitedb") {
        return Some(TargetIosDb::Calendar);
    }
    if lp.ends_with("callhistory.storedata") {
        return Some(TargetIosDb::CallHistory);
    }
    if ld.contains("mobilesafari") && (lp.ends_with("history.db") || lp.ends_with("browserstate.db")) {
        return Some(TargetIosDb::SafariHistory);
    }
    if lp == "media/photodata/photos.sqlite" {
        return Some(TargetIosDb::PhotosMetadata);
    }
    if lp.ends_with("cloudrecordings.db") || (lp.contains("recordings") && lp.ends_with(".db")) {
        return Some(TargetIosDb::VoiceMemosDb);
    }
    // Carve WAL & freelist deleted file/download records from Files App (FileProvider), Downloads, LocalSend, Jellyfin, Streamyfin, VLC, Chrome & Firefox!
    let is_sqlite_ext = lp.ends_with(".sqlite")
        || lp.ends_with(".sqlitedb")
        || lp.ends_with(".db")
        || lp.ends_with(".storedata");
    if is_sqlite_ext
        && (ld.contains("fileprovider")
            || ld.contains("documentsapp")
            || ld.contains("quicklook")
            || ld.contains("localsend")
            || ld.contains("jellyfin")
            || ld.contains("streamyfin")
            || ld.contains("vlc")
            || ld.contains("chrome")
            || ld.contains("firefox")
            || lp.contains("downloads"))
    {
        return Some(TargetIosDb::FilesAndAppDownloads);
    }
    None
}

/// Fallback schema sniffer for manifest-less / interrupted USB snapshot shards!
fn sniff_ios_db_from_schema_bytes(db_bytes: &[u8]) -> Option<TargetIosDb> {
    let head_len = db_bytes.len().min(65536);
    let ascii = String::from_utf8_lossy(&db_bytes[..head_len]);
    if ascii.contains("chat_message_join") || ascii.contains("attributedBody") {
        Some(TargetIosDb::SmsMessages)
    } else if ascii.contains("ZWAMESSAGE") || ascii.contains("ZWACHATSESSION") {
        Some(TargetIosDb::WhatsApp)
    } else if ascii.contains("ZICNOTEDATA") || ascii.contains("ZICCLOUDSYNCINGOBJECT") {
        Some(TargetIosDb::AppleNotes)
    } else if ascii.contains("ZCALLRECORD") {
        Some(TargetIosDb::CallHistory)
    } else if ascii.contains("ABPerson") && ascii.contains("ABMultiValue") {
        Some(TargetIosDb::Contacts)
    } else if ascii.contains("CalendarItem") {
        Some(TargetIosDb::Calendar)
    } else if ascii.contains("history_visits") && ascii.contains("history_items") {
        Some(TargetIosDb::SafariHistory)
    } else if ascii.contains("ZTRASHEDSTATE") && ascii.contains("ZASSET") {
        Some(TargetIosDb::PhotosMetadata)
    } else {
        None
    }
}

fn open_isolated_sqlite_snapshot(
    db_bytes: &[u8],
    wal_bytes: Option<&[u8]>,
    tag: &str,
) -> Option<Connection> {
    let safe_tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let tmp_db = std::env::temp_dir().join(format!(
        "recophone_iso_{}_{}.sqlite",
        safe_tag,
        std::process::id()
    ));
    std::fs::write(&tmp_db, db_bytes).ok()?;
    if let Some(wb) = wal_bytes {
        let tmp_wal = std::env::temp_dir().join(format!(
            "recophone_iso_{}_{}.sqlite-wal",
            safe_tag,
            std::process::id()
        ));
        let _ = std::fs::write(&tmp_wal, wb);
    }
    Connection::open_with_flags(
        &tmp_db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()
}

fn extract_structured_domain_rows(
    kind: TargetIosDb,
    conn: &Connection,
    vault_meta: &DiscoveredVault,
    vault_label: &str,
    entry: &VfsEntry,
    include_active: bool,
    active_text_lookup: &mut HashSet<String>,
) -> Vec<RecoveredItem> {
    let mut out = Vec::new();

    match kind {
        TargetIosDb::SmsMessages => {
            // Check iOS 16+ `chat_recoverable_message_join` / `deleted_messages` soft-deleted tracking
            let mut soft_deleted_ids = HashSet::new();
            if let Ok(mut s) = conn.prepare("SELECT message_id FROM chat_recoverable_message_join") {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(mid) = r.get::<_, i64>(0) {
                            soft_deleted_ids.insert(mid);
                        }
                    }
                }
            }

            let sql = "
                SELECT m.ROWID, m.text, m.attributedBody, m.date, m.is_from_me, h.id
                FROM message m
                LEFT JOIN handle h ON m.handle_id = h.ROWID
                ORDER BY m.date DESC
                LIMIT 10000
            ";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let rowid = r.get::<_, i64>(0).unwrap_or(0);
                        let text_col = r.get::<_, Option<String>>(1).ok().flatten();
                        let attr_blob = r.get::<_, Option<Vec<u8>>>(2).ok().flatten();
                        let raw_date = r.get::<_, Option<f64>>(3).ok().flatten().unwrap_or(0.0);
                        let is_from_me = r.get::<_, Option<i64>>(4).ok().flatten().unwrap_or(0) != 0;
                        let handle = r
                            .get::<_, Option<String>>(5)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "Unknown Contact".into());

                        let body = text_col
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| attr_blob.as_deref().and_then(extract_ios_attributed_body_text))
                            .unwrap_or_default();

                        if body.is_empty() {
                            continue;
                        }

                        let is_trashed = soft_deleted_ids.contains(&rowid);
                        if !is_trashed {
                            active_text_lookup.insert(body.clone());
                            if !include_active {
                                continue;
                            }
                        }

                        let origin = if is_trashed {
                            RecoveryOrigin::SoftDeletedTrash
                        } else {
                            RecoveryOrigin::ActiveLive
                        };
                        let direction = if is_from_me { "Sent to" } else { "From" };
                        let snippet: String = body.chars().take(80).collect();

                        out.push(RecoveredItem {
                            id: format!("{}:sms:{}", vault_meta.id, rowid),
                            category: DataCategory::Message,
                            origin,
                            is_deleted_or_recovered: is_trashed,
                            confidence: 1.0,
                            title: format!("{direction} {handle}: {snippet}"),
                            subtitle: Some(format!("{} • sms.db #{rowid}", origin.badge_label())),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: body.len() as u64,
                            timestamp: apple_ts_to_unix(raw_date),
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "message".into(),
                                page_or_frame_info: None,
                                sender_or_author: Some(if is_from_me {
                                    "Me".into()
                                } else {
                                    handle.clone()
                                }),
                                recipient_or_chat: Some(handle),
                                title_or_subject: None,
                                body_text: body,
                                extra_fields: BTreeMap::new(),
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::WhatsApp => {
            let sql = "
                SELECT Z_PK, ZTEXT, ZFROMJID, ZTOJID, ZMESSAGEDATE, ZISFROMME
                FROM ZWAMESSAGE
                WHERE ZTEXT IS NOT NULL AND ZTEXT != ''
                ORDER BY ZMESSAGEDATE DESC
                LIMIT 10000
            ";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk = r.get::<_, i64>(0).unwrap_or(0);
                        let body = r.get::<_, String>(1).unwrap_or_default();
                        let from_jid = r.get::<_, Option<String>>(2).ok().flatten();
                        let to_jid = r.get::<_, Option<String>>(3).ok().flatten();
                        let raw_date = r.get::<_, Option<f64>>(4).ok().flatten().unwrap_or(0.0);
                        let from_me = r.get::<_, Option<i64>>(5).ok().flatten().unwrap_or(0) != 0;

                        active_text_lookup.insert(body.clone());
                        if !include_active {
                            continue;
                        }

                        let peer = if from_me {
                            to_jid.unwrap_or_else(|| "WhatsApp Chat".into())
                        } else {
                            from_jid.unwrap_or_else(|| "WhatsApp Chat".into())
                        };
                        let snippet: String = body.chars().take(80).collect();

                        out.push(RecoveredItem {
                            id: format!("{}:wa:{}", vault_meta.id, pk),
                            category: DataCategory::WhatsAppAndChat,
                            origin: RecoveryOrigin::ActiveLive,
                            is_deleted_or_recovered: false,
                            confidence: 1.0,
                            title: format!("{peer}: {snippet}"),
                            subtitle: Some("WhatsApp ChatStorage.sqlite".into()),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: body.len() as u64,
                            timestamp: apple_ts_to_unix(raw_date),
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "ZWAMESSAGE".into(),
                                page_or_frame_info: None,
                                sender_or_author: Some(if from_me { "Me".into() } else { peer.clone() }),
                                recipient_or_chat: Some(peer),
                                title_or_subject: None,
                                body_text: body,
                                extra_fields: BTreeMap::new(),
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::AppleNotes => {
            let sql = "
                SELECT o.Z_PK, o.ZTITLE1, o.ZSNIPPET, o.ZMARKEDFORDELETION, o.ZMODIFICATIONDATE1, d.ZDATA
                FROM ZICCLOUDSYNCINGOBJECT o
                LEFT JOIN ZICNOTEDATA d ON o.ZNOTEDATA = d.Z_PK
                WHERE o.ZTITLE1 IS NOT NULL OR d.ZDATA IS NOT NULL
            ";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk = r.get::<_, i64>(0).unwrap_or(0);
                        let title = r
                            .get::<_, Option<String>>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "Untitled Note".into());
                        let snippet = r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default();
                        let deleted_flag =
                            r.get::<_, Option<i64>>(3).ok().flatten().unwrap_or(0) != 0;
                        let mod_date = r.get::<_, Option<f64>>(4).ok().flatten().unwrap_or(0.0);
                        let zdata = r.get::<_, Option<Vec<u8>>>(5).ok().flatten();

                        let full_text = zdata
                            .as_deref()
                            .and_then(decode_apple_note_gzip_protobuf)
                            .unwrap_or_else(|| format!("{title}\n{snippet}"));

                        if !deleted_flag {
                            active_text_lookup.insert(full_text.clone());
                            if !include_active {
                                continue;
                            }
                        }

                        let origin = if deleted_flag {
                            RecoveryOrigin::SoftDeletedTrash
                        } else {
                            RecoveryOrigin::ActiveLive
                        };

                        out.push(RecoveredItem {
                            id: format!("{}:note:{}", vault_meta.id, pk),
                            category: DataCategory::Note,
                            origin,
                            is_deleted_or_recovered: deleted_flag,
                            confidence: 1.0,
                            title: title.clone(),
                            subtitle: Some(format!("{} • NoteStore.sqlite", origin.badge_label())),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: full_text.len() as u64,
                            timestamp: apple_ts_to_unix(mod_date),
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "ZICCLOUDSYNCINGOBJECT".into(),
                                page_or_frame_info: None,
                                sender_or_author: None,
                                recipient_or_chat: None,
                                title_or_subject: Some(title),
                                body_text: full_text,
                                extra_fields: BTreeMap::new(),
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::CallHistory => {
            let sql = "SELECT Z_PK, ZADDRESS, ZDURATION, ZDATE, ZORIGINATED FROM ZCALLRECORD ORDER BY ZDATE DESC LIMIT 5000";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk = r.get::<_, i64>(0).unwrap_or(0);
                        let addr = r
                            .get::<_, Option<String>>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "Private Number".into());
                        let dur = r.get::<_, Option<f64>>(2).ok().flatten().unwrap_or(0.0);
                        let dt = r.get::<_, Option<f64>>(3).ok().flatten().unwrap_or(0.0);
                        let outgoing = r.get::<_, Option<i64>>(4).ok().flatten().unwrap_or(0) != 0;

                        active_text_lookup.insert(addr.clone());
                        if !include_active {
                            continue;
                        }
                        let dir_str = if outgoing { "Outgoing Call" } else { "Incoming Call" };
                        let body = format!("{dir_str} — {addr} ({:.0}s)", dur);

                        out.push(RecoveredItem {
                            id: format!("{}:call:{}", vault_meta.id, pk),
                            category: DataCategory::ContactAndCall,
                            origin: RecoveryOrigin::ActiveLive,
                            is_deleted_or_recovered: false,
                            confidence: 1.0,
                            title: body.clone(),
                            subtitle: Some("CallHistory.storedata".into()),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: body.len() as u64,
                            timestamp: apple_ts_to_unix(dt),
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "ZCALLRECORD".into(),
                                page_or_frame_info: None,
                                sender_or_author: Some(addr),
                                recipient_or_chat: None,
                                title_or_subject: Some(dir_str.into()),
                                body_text: body,
                                extra_fields: BTreeMap::new(),
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::Contacts => {
            let sql = "
                SELECT p.ROWID, p.First, p.Last, p.Organization,
                       GROUP_CONCAT(CASE WHEN mv.property = 3 THEN mv.value END, '; '),
                       GROUP_CONCAT(CASE WHEN mv.property = 4 THEN mv.value END, '; '),
                       GROUP_CONCAT(mv.value, ', ')
                FROM ABPerson p
                LEFT JOIN ABMultiValue mv ON mv.record_id = p.ROWID
                GROUP BY p.ROWID
                LIMIT 10000
            ";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let rowid = r.get::<_, i64>(0).unwrap_or(0);
                        let first = r.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default();
                        let last = r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default();
                        let org = r.get::<_, Option<String>>(3).ok().flatten().unwrap_or_default();
                        let phones = r.get::<_, Option<String>>(4).ok().flatten().unwrap_or_default();
                        let emails = r.get::<_, Option<String>>(5).ok().flatten().unwrap_or_default();
                        let vals = r.get::<_, Option<String>>(6).ok().flatten().unwrap_or_default();

                        let name = format!("{first} {last}").trim().to_string();
                        let display = if !name.is_empty() {
                            name
                        } else if !org.is_empty() {
                            org.clone()
                        } else {
                            vals.clone()
                        };
                        if display.is_empty() {
                            continue;
                        }
                        let body = format!("{display} — {vals}");
                        active_text_lookup.insert(display.clone());
                        if !include_active {
                            continue;
                        }

                        let mut extra = BTreeMap::new();
                        if !first.is_empty() {
                            extra.insert("first_name".into(), first);
                        }
                        if !last.is_empty() {
                            extra.insert("last_name".into(), last);
                        }
                        if !org.is_empty() {
                            extra.insert("organization".into(), org);
                        }
                        if !phones.is_empty() {
                            extra.insert("phones".into(), phones);
                        }
                        if !emails.is_empty() {
                            extra.insert("emails".into(), emails);
                        }

                        out.push(RecoveredItem {
                            id: format!("{}:contact:{}", vault_meta.id, rowid),
                            category: DataCategory::ContactAndCall,
                            origin: RecoveryOrigin::ActiveLive,
                            is_deleted_or_recovered: false,
                            confidence: 1.0,
                            title: display.clone(),
                            subtitle: Some(vals),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: body.len() as u64,
                            timestamp: entry.mtime,
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "ABPerson".into(),
                                page_or_frame_info: None,
                                sender_or_author: Some(display),
                                recipient_or_chat: None,
                                title_or_subject: None,
                                body_text: body,
                                extra_fields: extra,
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::Calendar => {
            let sql = "SELECT ROWID, summary, description, location, start_date, end_date FROM CalendarItem LIMIT 5000";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let rowid = r.get::<_, i64>(0).unwrap_or(0);
                        let summary = r
                            .get::<_, Option<String>>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let description = r
                            .get::<_, Option<String>>(2)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let location = r
                            .get::<_, Option<String>>(3)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let start_raw = r.get::<_, Option<f64>>(4).ok().flatten().unwrap_or(0.0);
                        let end_raw = r.get::<_, Option<f64>>(5).ok().flatten().unwrap_or(0.0);

                        if summary.is_empty() && description.is_empty() {
                            continue;
                        }
                        let start_unix = apple_ts_to_unix(start_raw);
                        let end_unix = apple_ts_to_unix(end_raw);
                        active_text_lookup.insert(summary.clone());
                        if !include_active {
                            continue;
                        }

                        let mut extra = BTreeMap::new();
                        extra.insert("summary".into(), summary.clone());
                        if !description.is_empty() {
                            extra.insert("description".into(), description.clone());
                        }
                        if !location.is_empty() {
                            extra.insert("location".into(), location.clone());
                        }
                        if let Some(su) = start_unix {
                            extra.insert("start_unix".into(), su.to_string());
                        }
                        if let Some(eu) = end_unix {
                            extra.insert("end_unix".into(), eu.to_string());
                        }

                        let body = [summary.as_str(), location.as_str(), description.as_str()]
                            .iter()
                            .filter(|s| !s.is_empty())
                            .copied()
                            .collect::<Vec<_>>()
                            .join(" — ");

                        out.push(RecoveredItem {
                            id: format!("{}:cal:{}", vault_meta.id, rowid),
                            category: DataCategory::Note,
                            origin: RecoveryOrigin::ActiveLive,
                            is_deleted_or_recovered: false,
                            confidence: 1.0,
                            title: if summary.is_empty() {
                                "Calendar Event".into()
                            } else {
                                summary.clone()
                            },
                            subtitle: Some("Calendar.sqlitedb".into()),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: body.len() as u64,
                            timestamp: start_unix,
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "CalendarItem".into(),
                                page_or_frame_info: None,
                                sender_or_author: None,
                                recipient_or_chat: None,
                                title_or_subject: Some(summary),
                                body_text: body,
                                extra_fields: extra,
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::SafariHistory => {
            let sql = "
                SELECT i.id, i.url, v.title, v.visit_time
                FROM history_items i
                LEFT JOIN history_visits v ON v.history_item = i.id
                ORDER BY v.visit_time DESC
                LIMIT 5000
            ";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let id = r.get::<_, i64>(0).unwrap_or(0);
                        let url = r.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default();
                        let title = r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default();
                        let vt = r.get::<_, Option<f64>>(3).ok().flatten().unwrap_or(0.0);
                        if url.is_empty() {
                            continue;
                        }
                        active_text_lookup.insert(url.clone());
                        if !include_active {
                            continue;
                        }
                        let disp = if title.is_empty() { url.clone() } else { format!("{title} ({url})") };
                        out.push(RecoveredItem {
                            id: format!("{}:safari:{}:{}", vault_meta.id, id, vt as i64),
                            category: DataCategory::SafariAndWeb,
                            origin: RecoveryOrigin::ActiveLive,
                            is_deleted_or_recovered: false,
                            confidence: 1.0,
                            title: disp,
                            subtitle: Some(url.clone()),
                            domain: entry.domain.clone(),
                            original_path: entry.relative_path.clone(),
                            size_bytes: url.len() as u64,
                            timestamp: apple_ts_to_unix(vt),
                            vault_id: vault_meta.id.clone(),
                            vault_label: vault_label.to_string(),
                            payload: RecoveredPayload::StructuredRecord {
                                db_domain: entry.domain.clone(),
                                db_path: entry.relative_path.clone(),
                                table_or_source: "history_items".into(),
                                page_or_frame_info: None,
                                sender_or_author: None,
                                recipient_or_chat: None,
                                title_or_subject: Some(title),
                                body_text: url,
                                extra_fields: BTreeMap::new(),
                            },
                        });
                    }
                }
            }
        }
        TargetIosDb::PhotosMetadata
        | TargetIosDb::Telegram
        | TargetIosDb::VoiceMemosDb
        | TargetIosDb::FilesAndAppDownloads => {
            // Active media blobs are already indexed by `recophone-carver-files`; here we specifically surface trashed `ZASSET` metadata rows!
            if matches!(kind, TargetIosDb::PhotosMetadata) {
                let sql = "SELECT Z_PK, ZFILENAME, ZORIGINALFILENAME, ZDIRECTORY, ZDATECREATED, ZTRASHEDSTATE FROM ZASSET WHERE ZTRASHEDSTATE > 0";
                if let Ok(mut stmt) = conn.prepare(sql) {
                    if let Ok(mut rows) = stmt.query([]) {
                        while let Ok(Some(r)) = rows.next() {
                            let pk = r.get::<_, i64>(0).unwrap_or(0);
                            let fname = r.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default();
                            let orig = r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_else(|| fname.clone());
                            let dir = r.get::<_, Option<String>>(3).ok().flatten().unwrap_or_default();
                            let dt = r.get::<_, Option<f64>>(4).ok().flatten().unwrap_or(0.0);
                            let body = format!("Trashed Photo/Video Record: {orig} ({dir}/{fname})");

                            out.push(RecoveredItem {
                                id: format!("{}:zasset_trash:{}", vault_meta.id, pk),
                                category: DataCategory::Photo,
                                origin: RecoveryOrigin::SoftDeletedTrash,
                                is_deleted_or_recovered: true,
                                confidence: 0.99,
                                title: format!("[Trashed Media] {orig}"),
                                subtitle: Some(format!("{dir}/{fname} • Photos.sqlite")),
                                domain: entry.domain.clone(),
                                original_path: entry.relative_path.clone(),
                                size_bytes: 0,
                                timestamp: apple_ts_to_unix(dt),
                                vault_id: vault_meta.id.clone(),
                                vault_label: vault_label.to_string(),
                                payload: RecoveredPayload::StructuredRecord {
                                    db_domain: entry.domain.clone(),
                                    db_path: entry.relative_path.clone(),
                                    table_or_source: "ZASSET (Recently Deleted)".into(),
                                    page_or_frame_info: None,
                                    sender_or_author: None,
                                    recipient_or_chat: None,
                                    title_or_subject: Some(orig),
                                    body_text: body,
                                    extra_fields: BTreeMap::new(),
                                },
                            });
                        }
                    }
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn recovers_deleted_rows_from_wal_frames_and_post_checkpoint_freeblocks() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!("recophone_sql_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let db_path = tmp_dir.join("sms.db");
        let wal_path = tmp_dir.join("sms.db-wal");

        // 1. Create a real SQLite DB in WAL mode, disable secure_delete (matching iOS default!), insert messages, then DELETE one!
        {
            let conn = Connection::open(&db_path)?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "secure_delete", "OFF")?;
            conn.execute_batch(
                "CREATE TABLE message (id INTEGER PRIMARY KEY, sender TEXT, body TEXT);
                 INSERT INTO message (sender, body) VALUES ('+15550001111', 'Keep this active message intact');
                 INSERT INTO message (sender, body) VALUES ('+15559998888', 'SECRET_DELETED_WAL_ZIP_PASSWORD_49281');
                 INSERT INTO message (sender, body) VALUES ('+15557776666', 'Third anchor message so leaf page stays 0x0D');",
            )?;
            // Force a flush to WAL before deleting so pre-delete frame exists in .sqlite-wal
            conn.execute(
                "DELETE FROM message WHERE body LIKE '%SECRET_DELETED_WAL_ZIP_PASSWORD_49281%'",
                [],
            )?;

            let db_raw = std::fs::read(&db_path)?;
            let wal_raw = std::fs::read(&wal_path).ok();
            let carved_wal = carve_sqlite_binary(&db_raw, wal_raw.as_deref());

            assert!(
                carved_wal.iter().any(|r| r
                    .extracted_texts
                    .iter()
                    .any(|t| t.contains("SECRET_DELETED_WAL_ZIP_PASSWORD_49281"))),
                "Must recover deleted message from WAL / pre-checkpoint frame! Carved: {carved_wal:?}"
            );

            // 2. Now force FULL WAL checkpoint (`TRUNCATE`) so `.sqlite-wal` is emptied and the deletion is committed into the main B-tree leaf page freeblock!
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }

        let db_after_ckpt = std::fs::read(&db_path)?;
        let carved_freeblock = carve_sqlite_binary(&db_after_ckpt, None);

        assert!(
            carved_freeblock.iter().any(|r| r
                .extracted_texts
                .iter()
                .any(|t| t.contains("SECRET_DELETED_WAL_ZIP_PASSWORD_49281"))),
            "Must STILL recover deleted message from B-tree leaf page freeblock even after WAL checkpoint! Carved: {carved_freeblock:?}"
        );

        // Verify the active message was NOT falsely marked as deleted!
        assert!(
            !carved_freeblock.iter().any(|r| r
                .extracted_texts
                .iter()
                .any(|t| t.contains("Keep this active message intact"))),
            "Active live rows must not be falsely flagged as deleted!"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }
}
