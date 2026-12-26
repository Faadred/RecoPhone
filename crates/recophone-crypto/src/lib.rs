//! Pure-Rust iOS Encrypted Backup Keybag (`BackupKeyBag`) Parser, Double-PBKDF2 Key Derivation
//! (iOS 10.2+ SHA-256 -> SHA-1), RFC 3394 AES-256 Key Unwrap, and AES-256-CBC File/Manifest Decryptor.

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use aes_kw::Kek;
use anyhow::{Context, Result, bail};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

type Aes256CbcDec = cbc::Decryptor<Aes256>;

#[derive(Debug, Error)]
pub enum BackupCryptoError {
    #[error("Backup is encrypted and requires a password to unlock")]
    PasswordRequired,
    #[error("Invalid backup password (RFC 3394 keybag integrity check failed)")]
    InvalidPassword,
    #[error("Protection class {0} key not found in unlocked keybag")]
    MissingClassKey(u32),
    #[error("Malformed BackupKeyBag or wrapped key: {0}")]
    MalformedKeybag(String),
}

#[derive(Debug, Clone, Default)]
struct ClassKeySlot {
    class_id: u32,
    wrap_flags: u32,
    wrapped_key: Vec<u8>,
}

/// Parsed and optionally unlocked iOS `BackupKeyBag` from `Manifest.plist`.
#[derive(Debug, Clone)]
pub struct BackupKeybag {
    pub version: u32,
    pub bag_type: u32,
    pub salt_sha256: Option<Vec<u8>>,
    pub iter_sha256: Option<u32>,
    pub salt_sha1: Vec<u8>,
    pub iter_sha1: u32,
    slots: Vec<ClassKeySlot>,
    unlocked_class_keys: HashMap<u32, [u8; 32]>,
    manifest_key_raw: Option<Vec<u8>>,
}

impl BackupKeybag {
    /// Loads `BackupKeyBag` and `ManifestKey` from a `Manifest.plist` path if `IsEncrypted == true`.
    /// Returns `Ok(None)` if the backup is unencrypted.
    pub fn from_manifest_plist(manifest_plist_path: &Path) -> Result<Option<Self>> {
        let val = plist::Value::from_file(manifest_plist_path)
            .with_context(|| format!("Failed to parse {}", manifest_plist_path.display()))?;
        let dict = val
            .as_dictionary()
            .context("Manifest.plist root is not a dictionary")?;

        let is_encrypted = dict
            .get("IsEncrypted")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        if !is_encrypted {
            return Ok(None);
        }

        let bag_bytes = dict
            .get("BackupKeyBag")
            .and_then(|v| v.as_data())
            .context("Encrypted Manifest.plist is missing BackupKeyBag data")?;

        let manifest_key_raw = dict
            .get("ManifestKey")
            .and_then(|v| v.as_data())
            .map(|b| b.to_vec());

        let mut bag = Self::from_bytes(bag_bytes)?;
        bag.manifest_key_raw = manifest_key_raw;
        Ok(Some(bag))
    }

    /// Parses a raw binary TLV `BackupKeyBag` blob.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut version = 0u32;
        let mut bag_type = 0u32;
        let mut salt_sha256 = None;
        let mut iter_sha256 = None;
        let mut salt_sha1 = Vec::new();
        let mut iter_sha1 = 0u32;

        let mut seen_header_uuid = false;
        let mut in_class_entries = false;
        let mut current_slot = ClassKeySlot::default();
        let mut has_current_slot = false;
        let mut slots = Vec::new();

        while pos + 8 <= data.len() {
            let tag = &data[pos..pos + 4];
            let len = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            if pos + len > data.len() {
                bail!(BackupCryptoError::MalformedKeybag(
                    "TLV length exceeds BackupKeyBag buffer".to_string()
                ));
            }
            let val = &data[pos..pos + len];
            pos += len;

            let read_u32 = |v: &[u8]| -> u32 {
                if v.len() == 4 {
                    u32::from_be_bytes(v.try_into().unwrap())
                } else {
                    0
                }
            };

            match tag {
                b"VERS" if !in_class_entries => version = read_u32(val),
                b"TYPE" if !in_class_entries => bag_type = read_u32(val),
                b"DPSL" if !in_class_entries => salt_sha256 = Some(val.to_vec()),
                b"DPIC" if !in_class_entries => iter_sha256 = Some(read_u32(val)),
                b"SALT" if !in_class_entries => salt_sha1 = val.to_vec(),
                b"ITER" if !in_class_entries => iter_sha1 = read_u32(val),
                b"UUID" => {
                    if !seen_header_uuid {
                        seen_header_uuid = true;
                    } else {
                        in_class_entries = true;
                        if has_current_slot && current_slot.class_id != 0 {
                            slots.push(current_slot);
                        }
                        current_slot = ClassKeySlot::default();
                        has_current_slot = true;
                    }
                }
                b"CLAS" => {
                    in_class_entries = true;
                    if !has_current_slot {
                        current_slot = ClassKeySlot::default();
                        has_current_slot = true;
                    } else if current_slot.class_id != 0 {
                        slots.push(current_slot);
                        current_slot = ClassKeySlot::default();
                    }
                    current_slot.class_id = read_u32(val);
                }
                b"WRAP" if in_class_entries => {
                    current_slot.wrap_flags = read_u32(val);
                }
                b"WPKY" if in_class_entries => {
                    current_slot.wrapped_key = val.to_vec();
                }
                _ => {}
            }
        }

        if has_current_slot && current_slot.class_id != 0 {
            slots.push(current_slot);
        }

        if salt_sha1.is_empty() || iter_sha1 == 0 {
            bail!(BackupCryptoError::MalformedKeybag(
                "Missing SALT or ITER in BackupKeyBag".to_string()
            ));
        }

        Ok(Self {
            version,
            bag_type,
            salt_sha256,
            iter_sha256,
            salt_sha1,
            iter_sha1,
            slots,
            unlocked_class_keys: HashMap::new(),
            manifest_key_raw: None,
        })
    }

    pub fn is_unlocked(&self) -> bool {
        !self.unlocked_class_keys.is_empty()
    }

    /// Derives the 32-byte passcode key (iOS 10.2+ double PBKDF2 or legacy single PBKDF2)
    /// and unwraps all passcode-wrapped Protection Class keys via RFC 3394 AES-256 Key Unwrap.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        let round1_material: Vec<u8> =
            if let (Some(dpsl), Some(dpic)) = (&self.salt_sha256, self.iter_sha256) {
                if dpic > 0 && !dpsl.is_empty() {
                    let mut intermediate = vec![0u8; 32];
                    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), dpsl, dpic, &mut intermediate)
                        .expect("HMAC-SHA256 accepts any key length");
                    intermediate
                } else {
                    password.as_bytes().to_vec()
                }
            } else {
                password.as_bytes().to_vec()
            };

        let mut passcode_key = [0u8; 32];
        pbkdf2::<Hmac<Sha1>>(
            &round1_material,
            &self.salt_sha1,
            self.iter_sha1,
            &mut passcode_key,
        )
        .expect("HMAC-SHA1 accepts any key length");

        let kek = Kek::<Aes256>::from(passcode_key);
        let mut unwrapped_map = HashMap::new();
        let mut attempted = 0usize;

        for slot in &self.slots {
            // Bit 0x2 indicates wrapped with user backup password key
            if (slot.wrap_flags & 2) != 0 && slot.wrapped_key.len() == 40 {
                attempted += 1;
                match kek.unwrap_vec(&slot.wrapped_key) {
                    Ok(raw) if raw.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&raw);
                        unwrapped_map.insert(slot.class_id, arr);
                    }
                    _ => {
                        bail!(BackupCryptoError::InvalidPassword);
                    }
                }
            }
        }

        if attempted == 0 || unwrapped_map.is_empty() {
            bail!(BackupCryptoError::MalformedKeybag(
                "No password-wrapped protection class keys found in BackupKeyBag".to_string()
            ));
        }

        self.unlocked_class_keys = unwrapped_map;
        Ok(())
    }

    /// Unwraps a 40-byte RFC 3394 wrapped per-file key (or 44-byte `[4B LE class_id | 40B wrapped_key]`)
    /// using the unlocked Protection Class key.
    pub fn unwrap_per_file_key(
        &self,
        wrapped_or_prefixed: &[u8],
        fallback_class: Option<u32>,
    ) -> Result<[u8; 32]> {
        let (class_id, wrapped) = if wrapped_or_prefixed.len() == 44 {
            let cid = u32::from_le_bytes(wrapped_or_prefixed[0..4].try_into().unwrap());
            (cid, &wrapped_or_prefixed[4..44])
        } else if wrapped_or_prefixed.len() == 40 {
            let cid = fallback_class.ok_or_else(|| {
                BackupCryptoError::MalformedKeybag(
                    "40-byte wrapped key provided without ProtectionClass".to_string(),
                )
            })?;
            (cid, wrapped_or_prefixed)
        } else {
            bail!(BackupCryptoError::MalformedKeybag(format!(
                "Unexpected wrapped key length: {} bytes",
                wrapped_or_prefixed.len()
            )));
        };

        let class_key = self
            .unlocked_class_keys
            .get(&class_id)
            .ok_or(BackupCryptoError::MissingClassKey(class_id))?;

        let kek = Kek::<Aes256>::from(*class_key);
        let unwrapped = kek.unwrap_vec(wrapped).map_err(|_| {
            BackupCryptoError::MalformedKeybag(format!(
                "RFC 3394 AES Key Unwrap failed for protection class {class_id}"
            ))
        })?;

        if unwrapped.len() != 32 {
            bail!(BackupCryptoError::MalformedKeybag(
                "Unwrapped file key is not 32 bytes".to_string()
            ));
        }

        let mut out = [0u8; 32];
        out.copy_from_slice(&unwrapped);
        Ok(out)
    }

    /// Decrypts the encrypted `Manifest.db` bytes using `ManifestKey` from `Manifest.plist`.
    pub fn decrypt_manifest_db_bytes(&self, encrypted_db: &[u8]) -> Result<Vec<u8>> {
        if encrypted_db.starts_with(b"SQLite format 3\0") {
            return Ok(encrypted_db.to_vec());
        }
        let mk = self
            .manifest_key_raw
            .as_deref()
            .context("Manifest.plist did not contain ManifestKey")?;

        let db_key = self.unwrap_per_file_key(mk, None)?;
        let mut plain = decrypt_aes256_cbc_zero_iv(&db_key, encrypted_db, None)?;

        // SQLite files must start with "SQLite format 3\0"
        if !plain.starts_with(b"SQLite format 3\0") {
            bail!("Decrypted Manifest.db header does not match 'SQLite format 3\\0'");
        }

        // Strip trailing PKCS#7 padding if present past SQLite page boundary
        if plain.len() >= 32 {
            let mut page_size = u16::from_be_bytes([plain[16], plain[17]]) as usize;
            if page_size == 1 {
                page_size = 65536;
            }
            let page_count =
                u32::from_be_bytes([plain[28], plain[29], plain[30], plain[31]]) as usize;
            if page_size >= 512 && page_count > 0 {
                let exact_sqlite_len = page_size.saturating_mul(page_count);
                if exact_sqlite_len <= plain.len() && plain.len() - exact_sqlite_len <= 16 {
                    plain.truncate(exact_sqlite_len);
                }
            }
        }

        Ok(plain)
    }

    /// Decrypts an individual backup file blob (`00/00abcd...`) using its `MBFile` wrapped key and exact logical size.
    pub fn decrypt_file_blob(
        &self,
        ciphertext: &[u8],
        wrapped_key: &[u8],
        protection_class: Option<u32>,
        logical_size: Option<u64>,
    ) -> Result<Vec<u8>> {
        let file_key = self.unwrap_per_file_key(wrapped_key, protection_class)?;
        decrypt_aes256_cbc_zero_iv(&file_key, ciphertext, logical_size)
    }
}

/// Decrypts AES-256-CBC with a zero IV (`[0u8; 16]`), truncating to `logical_size` if known or stripping PKCS#7 padding.
pub fn decrypt_aes256_cbc_zero_iv(
    key: &[u8; 32],
    ciphertext: &[u8],
    logical_size: Option<u64>,
) -> Result<Vec<u8>> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    if ciphertext.len() % 16 != 0 {
        bail!(
            "AES-256-CBC ciphertext length ({}) is not a multiple of 16 bytes",
            ciphertext.len()
        );
    }

    let iv = [0u8; 16];
    let mut buf = ciphertext.to_vec();
    Aes256CbcDec::new(key.into(), &iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|e| anyhow::anyhow!("AES-256-CBC block decrypt error: {e:?}"))?;

    if let Some(sz) = logical_size {
        let sz_usize = sz as usize;
        if sz_usize <= buf.len() {
            buf.truncate(sz_usize);
            return Ok(buf);
        }
    }

    // Fallback: check valid PKCS#7 padding (1..=16)
    if let Some(&pad) = buf.last() {
        let pad_len = pad as usize;
        if (1..=16).contains(&pad_len)
            && buf.len() >= pad_len
            && buf[buf.len() - pad_len..].iter().all(|&b| b == pad)
        {
            buf.truncate(buf.len() - pad_len);
        }
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncryptMut, block_padding::Pkcs7};

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    fn push_tlv(out: &mut Vec<u8>, tag: &[u8; 4], val: &[u8]) {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
        out.extend_from_slice(val);
    }

    #[test]
    fn roundtrip_ios_double_pbkdf2_keybag_and_aes_cbc_decrypt() {
        let password = "correct-horse-battery-staple";
        let dpsl = [0x11u8; 20];
        let dpic = 1_000u32;
        let salt = [0x22u8; 20];
        let iter = 500u32;

        let mut round1 = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &dpsl, dpic, &mut round1).unwrap();
        let mut passcode_key = [0u8; 32];
        pbkdf2::<Hmac<Sha1>>(&round1, &salt, iter, &mut passcode_key).unwrap();

        let class3_key = [0x33u8; 32];
        let wrapped_class3 = Kek::<Aes256>::from(passcode_key)
            .wrap_vec(&class3_key)
            .unwrap();

        let mut tlv = Vec::new();
        push_tlv(&mut tlv, b"VERS", &3u32.to_be_bytes());
        push_tlv(&mut tlv, b"TYPE", &1u32.to_be_bytes());
        push_tlv(&mut tlv, b"UUID", &[0xAA; 16]);
        push_tlv(&mut tlv, b"DPSL", &dpsl);
        push_tlv(&mut tlv, b"DPIC", &dpic.to_be_bytes());
        push_tlv(&mut tlv, b"SALT", &salt);
        push_tlv(&mut tlv, b"ITER", &iter.to_be_bytes());
        // Class 3 entry
        push_tlv(&mut tlv, b"UUID", &[0xBB; 16]);
        push_tlv(&mut tlv, b"CLAS", &3u32.to_be_bytes());
        push_tlv(&mut tlv, b"WRAP", &2u32.to_be_bytes());
        push_tlv(&mut tlv, b"WPKY", &wrapped_class3);

        let mut bag = BackupKeybag::from_bytes(&tlv).expect("parse TLV");
        assert!(bag.unlock("wrong-password").is_err());
        bag.unlock(password).expect("unlock with valid password");

        // Wrap a per-file key under Class 3
        let file_key = [0x77u8; 32];
        let wrapped_file_key = Kek::<Aes256>::from(class3_key)
            .wrap_vec(&file_key)
            .unwrap();
        let mut prefixed = 3u32.to_le_bytes().to_vec();
        prefixed.extend_from_slice(&wrapped_file_key);

        let original = b"PK\x03\x04Hello RecoPhone Encrypted iPhone ZIP payload!";
        let mut enc_buf = vec![0u8; original.len() + 16];
        enc_buf[..original.len()].copy_from_slice(original);
        let ct = Aes256CbcEnc::new((&file_key).into(), (&[0u8; 16]).into())
            .encrypt_padded_mut::<Pkcs7>(&mut enc_buf, original.len())
            .unwrap();

        let recovered = bag
            .decrypt_file_blob(ct, &prefixed, Some(3), Some(original.len() as u64))
            .expect("decrypt blob");
        assert_eq!(recovered, original);
    }
}
