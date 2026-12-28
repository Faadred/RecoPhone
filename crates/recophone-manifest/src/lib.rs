//! Read-only iOS `Manifest.db` + `NSKeyedArchiver` (`MBFile`) Virtual Filesystem Indexer,
//! supporting Unencrypted MobileBackup2, Encrypted MobileBackup2 (with `recophone-crypto`),
//! and Direct AFC / HouseArrest Triage Vaults.

use anyhow::{Context, Result, bail};
use recophone_crypto::{BackupCryptoError, BackupKeybag};
use recophone_types::VfsEntry;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Loaded Virtual Filesystem representation of a backup or triage snapshot vault.
pub struct LoadedVaultVfs {
    pub vault_dir: PathBuf,
    pub is_encrypted: bool,
    pub keybag: Option<BackupKeybag>,
    pub entries: Vec<VfsEntry>,
}

impl LoadedVaultVfs {
    /// Reads the raw or transparently decrypted bytes of a `VfsEntry` in strict read-only mode.
    pub fn read_entry_bytes(&self, entry: &VfsEntry) -> Result<Vec<u8>> {
        if !entry.exists_on_disk {
            bail!("Blob does not exist on disk: {}", entry.disk_blob_path.display());
        }
        let raw = std::fs::read(&entry.disk_blob_path)
            .with_context(|| format!("Failed reading {}", entry.disk_blob_path.display()))?;

        if self.is_encrypted {
            if let Some(ref wrapped_key) = entry.wrapped_encryption_key {
                let bag = self
                    .keybag
                    .as_ref()
                    .ok_or(BackupCryptoError::PasswordRequired)?;
                if !bag.is_unlocked() {
                    bail!(BackupCryptoError::PasswordRequired);
                }
                let logical_size = if entry.size > 0 {
                    Some(entry.size)
                } else {
                    None
                };
                return bag.decrypt_file_blob(
                    &raw,
                    wrapped_key,
                    entry.protection_class,
                    logical_size,
                );
            }
        }

        Ok(raw)
    }

    /// Reads up to `max_bytes` from the start of a `VfsEntry` (useful for fast magic-byte header classification).
    pub fn read_entry_prefix(&self, entry: &VfsEntry, max_bytes: usize) -> Result<Vec<u8>> {
        if !entry.exists_on_disk {
            bail!("Blob does not exist on disk");
        }
        use std::io::Read;
        let mut f = std::fs::File::open(&entry.disk_blob_path)?;
        // Align to 16-byte AES block boundary + 16 bytes when encrypted
        let to_read = ((max_bytes + 31) / 16) * 16;
        let mut buf = vec![0u8; to_read];
        let mut total = 0usize;
        while total < to_read {
            let n = f.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);

        if self.is_encrypted {
            if let Some(ref wrapped_key) = entry.wrapped_encryption_key {
                let bag = self
                    .keybag
                    .as_ref()
                    .ok_or(BackupCryptoError::PasswordRequired)?;
                if !bag.is_unlocked() {
                    bail!(BackupCryptoError::PasswordRequired);
                }
                let aligned = (buf.len() / 16) * 16;
                if aligned == 0 {
                    return Ok(Vec::new());
                }
                let file_key = bag.unwrap_per_file_key(wrapped_key, entry.protection_class)?;
                let target_sz = entry.size.min(max_bytes as u64);
                let mut plain = recophone_crypto::decrypt_aes256_cbc_zero_iv(
                    &file_key,
                    &buf[..aligned],
                    Some(target_sz),
                )?;
                if plain.len() > max_bytes {
                    plain.truncate(max_bytes);
                }
                return Ok(plain);
            }
        }

        if buf.len() > max_bytes {
            buf.truncate(max_bytes);
        }
        Ok(buf)
    }
}

/// Resolves the backup password to use for a vault: explicit user-provided password first,
/// then `recophone_vault_meta.json` (`auto_temp_password`) recorded during Deep Logical+ capture,
/// and finally any unremoved (`SET` without a matching later `REMOVED_SUCCESSFULLY`) entry in
/// durable per-UDID `DEEP_LOGICAL_PASSWORDS_<UDID>.log` files in the parent vault root(s).
pub fn resolve_effective_vault_password(
    vault_dir: &Path,
    password: Option<&str>,
) -> Option<String> {
    if let Some(pw) = password {
        if !pw.is_empty() {
            return Some(pw.to_string());
        }
    }
    let meta_path = vault_dir.join("recophone_vault_meta.json");
    if meta_path.is_file() {
        if let Ok(bytes) = std::fs::read(&meta_path) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(pw) = val.get("auto_temp_password").and_then(|v| v.as_str()) {
                    if !pw.is_empty() {
                        return Some(pw.to_string());
                    }
                }
            }
        }
    }
    if let Some(udid) = vault_dir.file_name().and_then(|s| s.to_str()) {
        let log_name = format!("DEEP_LOGICAL_PASSWORDS_{udid}.log");
        for ancestor in [vault_dir.parent(), vault_dir.parent().and_then(|p| p.parent())]
            .into_iter()
            .flatten()
        {
            let log_path = ancestor.join(&log_name);
            if log_path.is_file() {
                if let Ok(content) = std::fs::read_to_string(&log_path) {
                    if let Some(pw) = find_unremoved_temp_password(&content) {
                        return Some(pw);
                    }
                }
            }
        }
    }
    None
}

fn find_unremoved_temp_password(log_content: &str) -> Option<String> {
    let mut pending: Vec<String> = Vec::new();
    for line in log_content.lines() {
        let trimmed = line.trim();
        let Some(pw_idx) = trimmed.find("password=") else {
            continue;
        };
        let pw = trimmed[pw_idx + "password=".len()..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim();
        if pw.is_empty() {
            continue;
        }
        if trimmed.contains("] SET ") {
            pending.push(pw.to_string());
        } else if trimmed.contains("] REMOVED_SUCCESSFULLY ") {
            pending.retain(|p| p != pw);
        }
    }
    pending.pop()
}

/// Indexes a vault directory (MobileBackup2 snapshot, legacy iOS 5-9 Manifest.mbdb backup,
/// local iTunes/Apple Devices backup, iMazing version, or AFC triage dump)
/// without writing a single byte inside `vault_dir`.
pub fn index_vault_readonly(vault_dir: &Path, password: Option<&str>) -> Result<LoadedVaultVfs> {
    let effective_pw = resolve_effective_vault_password(vault_dir, password);
    let pw_ref = effective_pw.as_deref();

    // Case 1: AFC Triage Dump (`recophone_triage.json` or `MediaDomain` folder without `Manifest.db`/`Manifest.mbdb`)
    let manifest_db_path = vault_dir.join("Manifest.db");
    let manifest_mbdb_path = vault_dir.join("Manifest.mbdb");
    let manifest_plist_path = vault_dir.join("Manifest.plist");

    if !manifest_db_path.exists()
        && !manifest_mbdb_path.exists()
        && (vault_dir.join("recophone_triage.json").exists()
            || vault_dir.join("MediaDomain").exists()
            || vault_dir.join("Status.plist").exists())
    {
        return index_afc_triage_vault(vault_dir);
    }

    // Case 2: Legacy iOS 5-9 binary `Manifest.mbdb` backup
    if !manifest_db_path.exists() && manifest_mbdb_path.exists() {
        let mut keybag = if manifest_plist_path.exists() {
            BackupKeybag::from_manifest_plist(&manifest_plist_path)?
        } else {
            None
        };
        let is_encrypted = keybag.is_some();
        if let (Some(bag), Some(pw)) = (keybag.as_mut(), pw_ref) {
            let _ = bag.unlock(pw);
        }
        let entries = read_manifest_mbdb_readonly(&manifest_mbdb_path, vault_dir)?;
        return Ok(LoadedVaultVfs {
            vault_dir: vault_dir.to_path_buf(),
            is_encrypted,
            keybag,
            entries,
        });
    }

    if !manifest_db_path.exists() {
        bail!(
            "Vault at {} does not contain Manifest.db, Manifest.mbdb, or AFC triage structure",
            vault_dir.display()
        );
    }

    let mut keybag = if manifest_plist_path.exists() {
        BackupKeybag::from_manifest_plist(&manifest_plist_path)?
    } else {
        None
    };

    let is_encrypted = keybag.is_some();

    // Determine if Manifest.db itself is encrypted on disk
    let db_header = read_first_16(&manifest_db_path)?;
    let db_file_encrypted = &db_header != b"SQLite format 3\0";

    let mut temp_decrypted_db: Option<PathBuf> = None;
    let sqlite_path_to_open = if db_file_encrypted {
        let bag = keybag
            .as_mut()
            .context("Manifest.db is encrypted, but Manifest.plist has no BackupKeyBag")?;
        let pw = pw_ref.ok_or(BackupCryptoError::PasswordRequired)?;
        bag.unlock(pw)?;

        let enc_bytes = std::fs::read(&manifest_db_path)?;
        let dec_bytes = bag.decrypt_manifest_db_bytes(&enc_bytes)?;

        let tmp_path = std::env::temp_dir().join(format!(
            "recophone_manifest_{}.sqlite",
            std::process::id()
        ));
        std::fs::write(&tmp_path, dec_bytes)?;
        temp_decrypted_db = Some(tmp_path.clone());
        tmp_path
    } else {
        if let (Some(bag), Some(pw)) = (keybag.as_mut(), pw_ref) {
            let _ = bag.unlock(pw);
        }
        manifest_db_path.clone()
    };

    let entries_res = read_manifest_sqlite_readonly(&sqlite_path_to_open, vault_dir);

    if let Some(tmp) = temp_decrypted_db {
        let _ = std::fs::remove_file(tmp);
    }

    let entries = entries_res?;

    Ok(LoadedVaultVfs {
        vault_dir: vault_dir.to_path_buf(),
        is_encrypted,
        keybag,
        entries,
    })
}

fn read_first_16(path: &Path) -> Result<[u8; 16]> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = [0u8; 16];
    let n = f.read(&mut buf)?;
    if n < 16 {
        bail!("File {} is smaller than 16 bytes", path.display());
    }
    Ok(buf)
}

fn read_manifest_sqlite_readonly(sqlite_path: &Path, vault_dir: &Path) -> Result<Vec<VfsEntry>> {
    // Open with immutable=1 URI so SQLite NEVER creates -wal/-shm or touches the backup folder!
    let uri = format!(
        "file:{}?mode=ro&immutable=1",
        sqlite_path.to_string_lossy().replace('\\', "/")
    );
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .or_else(|_| {
        Connection::open_with_flags(
            sqlite_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    })
    .with_context(|| format!("Failed opening Manifest.db at {}", sqlite_path.display()))?;

    let mut stmt = conn
        .prepare("SELECT fileID, domain, relativePath, flags, file FROM Files")
        .context("Manifest.db is missing 'Files' table")?;

    let mut rows = stmt.query([])?;
    let mut entries = Vec::new();

    while let Some(row) = rows.next()? {
        let file_id: String = row.get(0)?;
        let domain: String = row.get::<_, Option<String>>(1)?.unwrap_or_default();
        let relative_path: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let flags: u32 = row.get::<_, Option<u32>>(3)?.unwrap_or(0);
        let mbfile_blob: Option<Vec<u8>> = row.get(4)?;

        let meta = mbfile_blob
            .as_deref()
            .and_then(parse_mbfile_keyed_archive)
            .unwrap_or_default();

        let disk_blob_path = resolve_blob_path(vault_dir, &file_id);
        let exists_on_disk = disk_blob_path.is_file();
        let size = if meta.size > 0 {
            meta.size
        } else if exists_on_disk {
            std::fs::metadata(&disk_blob_path)
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        };

        entries.push(VfsEntry {
            file_id,
            domain,
            relative_path,
            flags,
            size,
            mtime: meta.last_modified,
            birthtime: meta.birth,
            protection_class: meta.protection_class,
            wrapped_encryption_key: meta.encryption_key,
            digest: meta.digest,
            disk_blob_path,
            exists_on_disk,
        });
    }

    Ok(entries)
}

fn resolve_blob_path(vault_dir: &Path, file_id: &str) -> PathBuf {
    if file_id.len() >= 2 {
        let sharded = vault_dir.join(&file_id[..2]).join(file_id);
        if sharded.exists() {
            return sharded;
        }
    }
    let flat = vault_dir.join(file_id);
    if flat.exists() {
        return flat;
    }
    if file_id.len() >= 2 {
        vault_dir.join(&file_id[..2]).join(file_id)
    } else {
        flat
    }
}

#[derive(Default)]
struct ParsedMbFile {
    size: u64,
    last_modified: Option<i64>,
    birth: Option<i64>,
    protection_class: Option<u32>,
    encryption_key: Option<Vec<u8>>,
    digest: Option<Vec<u8>>,
}

/// Parses Apple's `NSKeyedArchiver` binary plist stored in `Manifest.db -> Files.file`.
fn parse_mbfile_keyed_archive(blob: &[u8]) -> Option<ParsedMbFile> {
    let val = plist::from_bytes::<plist::Value>(blob).ok()?;
    let root = val.as_dictionary()?;
    let objects = root.get("$objects")?.as_array()?;

    let root_uid = root
        .get("$top")
        .and_then(|t| t.as_dictionary())
        .and_then(|d| d.get("root"))
        .and_then(|u| u.as_uid())
        .map(|u| u.get() as usize)
        .unwrap_or(1);

    let mb_dict = objects.get(root_uid)?.as_dictionary()?;

    let size = mb_dict
        .get("Size")
        .and_then(plist_as_u64)
        .unwrap_or(0);
    let last_modified = mb_dict.get("LastModified").and_then(plist_as_i64);
    let birth = mb_dict.get("Birth").and_then(plist_as_i64);
    let protection_class = mb_dict
        .get("ProtectionClass")
        .and_then(plist_as_u64)
        .map(|v| v as u32);

    let encryption_key = mb_dict
        .get("EncryptionKey")
        .and_then(|v| resolve_nsdata(objects, v));
    let digest = mb_dict
        .get("Digest")
        .and_then(|v| resolve_nsdata(objects, v));

    Some(ParsedMbFile {
        size,
        last_modified,
        birth,
        protection_class,
        encryption_key,
        digest,
    })
}

fn resolve_nsdata(objects: &[plist::Value], val: &plist::Value) -> Option<Vec<u8>> {
    match val {
        plist::Value::Data(d) => Some(d.clone()),
        plist::Value::Uid(uid) => {
            let target = objects.get(uid.get() as usize)?;
            if let Some(d) = target.as_data() {
                return Some(d.to_vec());
            }
            if let Some(dict) = target.as_dictionary() {
                if let Some(d) = dict.get("NS.data").and_then(|x| x.as_data()) {
                    return Some(d.to_vec());
                }
            }
            None
        }
        _ => None,
    }
}

fn plist_as_u64(v: &plist::Value) -> Option<u64> {
    v.as_unsigned_integer()
        .or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
}

fn plist_as_i64(v: &plist::Value) -> Option<i64> {
    v.as_signed_integer()
        .or_else(|| v.as_unsigned_integer().and_then(|u| i64::try_from(u).ok()))
}

fn index_afc_triage_vault(vault_dir: &Path) -> Result<LoadedVaultVfs> {
    let mut entries = Vec::new();
    for entry in WalkDir::new(vault_dir).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if p.file_name().and_then(|s| s.to_str()) == Some("recophone_triage.json") {
            continue;
        }
        let rel_full = match p.strip_prefix(vault_dir) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        let (domain, relative_path) = if let Some(rest) = rel_full.strip_prefix("MediaDomain/") {
            ("MediaDomain".to_string(), rest.to_string())
        } else if let Some(rest) = rel_full.strip_prefix("AppContainers/") {
            if let Some((bundle, sub)) = rest.split_once('/') {
                (format!("AppDomain-{bundle}"), sub.to_string())
            } else {
                ("AppDomain".to_string(), rest.to_string())
            }
        } else {
            ("AfcTriageDomain".to_string(), rel_full.clone())
        };

        let meta = std::fs::metadata(p).ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);

        entries.push(VfsEntry {
            file_id: format!("afc:{rel_full}"),
            domain,
            relative_path,
            flags: 1,
            size,
            mtime,
            birthtime: mtime,
            protection_class: None,
            wrapped_encryption_key: None,
            digest: None,
            disk_blob_path: p.to_path_buf(),
            exists_on_disk: true,
        });
    }

    Ok(LoadedVaultVfs {
        vault_dir: vault_dir.to_path_buf(),
        is_encrypted: false,
        keybag: None,
        entries,
    })
}

fn read_mbdb_field(data: &[u8], pos: &mut usize) -> Result<Option<Vec<u8>>> {
    if *pos + 2 > data.len() {
        bail!("Unexpected EOF reading Manifest.mbdb length");
    }
    let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    if len == 0xFFFF {
        return Ok(None);
    }
    let end = *pos + len as usize;
    if end > data.len() {
        bail!("Unexpected EOF reading Manifest.mbdb field");
    }
    let out = data[*pos..end].to_vec();
    *pos = end;
    Ok(Some(out))
}

fn read_mbdb_string(data: &[u8], pos: &mut usize) -> Result<String> {
    Ok(read_mbdb_field(data, pos)?
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default())
}

/// Pure-Rust parser for legacy iOS 5-9 binary `Manifest.mbdb` backup manifests.
fn read_manifest_mbdb_readonly(mbdb_path: &Path, vault_dir: &Path) -> Result<Vec<VfsEntry>> {
    use sha1::{Digest, Sha1};

    let data = std::fs::read(mbdb_path)
        .with_context(|| format!("Failed reading Manifest.mbdb at {}", mbdb_path.display()))?;
    if data.len() < 6 || &data[0..6] != b"mbdb\x05\x00" {
        bail!("Invalid Manifest.mbdb header at {}", mbdb_path.display());
    }

    let mut pos = 6usize;
    let mut entries = Vec::new();

    while pos < data.len() {
        let domain = read_mbdb_string(&data, &mut pos)?;
        let relative_path = read_mbdb_string(&data, &mut pos)?;
        let _link_target = read_mbdb_field(&data, &mut pos)?;
        let digest = read_mbdb_field(&data, &mut pos)?;
        let wrapped_encryption_key = read_mbdb_field(&data, &mut pos)?;

        if pos + 40 > data.len() {
            bail!("Unexpected EOF reading Manifest.mbdb record trailer");
        }
        let mode = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let _inode = u64::from_be_bytes(data[pos + 2..pos + 10].try_into().unwrap());
        let _uid = u32::from_be_bytes(data[pos + 10..pos + 14].try_into().unwrap());
        let _gid = u32::from_be_bytes(data[pos + 14..pos + 18].try_into().unwrap());
        let mtime = u32::from_be_bytes(data[pos + 18..pos + 22].try_into().unwrap()) as i64;
        let _atime = u32::from_be_bytes(data[pos + 22..pos + 26].try_into().unwrap());
        let ctime = u32::from_be_bytes(data[pos + 26..pos + 30].try_into().unwrap()) as i64;
        let size = u64::from_be_bytes(data[pos + 30..pos + 38].try_into().unwrap());
        let protection_class = data[pos + 38] as u32;
        let num_props = data[pos + 39] as usize;
        pos += 40;

        for _ in 0..num_props {
            let _prop_name = read_mbdb_field(&data, &mut pos)?;
            let _prop_val = read_mbdb_field(&data, &mut pos)?;
        }

        // Skip pure directory entries (`S_IFDIR = 0x4000`)
        if (mode & 0xF000) == 0x4000 {
            continue;
        }

        let key_str = format!("{domain}-{relative_path}");
        let file_id = hex::encode(Sha1::digest(key_str.as_bytes()));
        let disk_blob_path = resolve_blob_path(vault_dir, &file_id);
        let exists_on_disk = disk_blob_path.is_file();
        let effective_size = if size > 0 {
            size
        } else if exists_on_disk {
            std::fs::metadata(&disk_blob_path)
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        };

        entries.push(VfsEntry {
            file_id,
            domain,
            relative_path,
            flags: if (mode & 0xF000) == 0xA000 { 4 } else { 1 },
            size: effective_size,
            mtime: if mtime > 0 { Some(mtime) } else { None },
            birthtime: if ctime > 0 { Some(ctime) } else { None },
            protection_class: Some(protection_class),
            wrapped_encryption_key,
            digest,
            disk_blob_path,
            exists_on_disk,
        });
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::{Digest, Sha1};

    fn push_mbdb_str(buf: &mut Vec<u8>, s: Option<&str>) {
        match s {
            None => buf.extend_from_slice(&0xFFFFu16.to_be_bytes()),
            Some(val) => {
                buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
                buf.extend_from_slice(val.as_bytes());
            }
        }
    }

    #[test]
    fn indexes_legacy_ios_manifest_mbdb_and_reads_flat_blob() {
        let dir = std::env::temp_dir().join(format!("recophone_mbdb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let domain = "HomeDomain";
        let rel_path = "Library/Notes/legacy.txt";
        let payload = b"Legacy iOS 9 MBDB recovered note!";
        let file_id = hex::encode(Sha1::digest(format!("{domain}-{rel_path}").as_bytes()));
        std::fs::write(dir.join(&file_id), payload).unwrap();

        let mut mbdb = Vec::new();
        mbdb.extend_from_slice(b"mbdb\x05\x00");
        push_mbdb_str(&mut mbdb, Some(domain));
        push_mbdb_str(&mut mbdb, Some(rel_path));
        push_mbdb_str(&mut mbdb, None); // link_target
        push_mbdb_str(&mut mbdb, None); // digest
        push_mbdb_str(&mut mbdb, None); // encryption_key
        mbdb.extend_from_slice(&0x81A4u16.to_be_bytes()); // regular file mode
        mbdb.extend_from_slice(&42u64.to_be_bytes()); // inode
        mbdb.extend_from_slice(&501u32.to_be_bytes()); // uid
        mbdb.extend_from_slice(&501u32.to_be_bytes()); // gid
        mbdb.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // mtime
        mbdb.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // atime
        mbdb.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // ctime
        mbdb.extend_from_slice(&(payload.len() as u64).to_be_bytes()); // size
        mbdb.push(4); // protection class
        mbdb.push(0); // num_props
        std::fs::write(dir.join("Manifest.mbdb"), &mbdb).unwrap();

        let vfs = index_vault_readonly(&dir, None).expect("parse Manifest.mbdb");
        assert_eq!(vfs.entries.len(), 1);
        assert_eq!(vfs.entries[0].file_id, file_id);
        let read_back = vfs.read_entry_bytes(&vfs.entries[0]).unwrap();
        assert_eq!(read_back, payload);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
