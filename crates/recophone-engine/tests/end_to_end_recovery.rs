use flate2::{Compression, write::GzEncoder};
use recophone_engine::{
    ScanOptions, export_recovered_items, export_single_zip_member, run_forensic_scan,
};
use recophone_types::{DataCategory, RecoveryOrigin};
use rusqlite::Connection;
use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::Arc;

fn add_vault_blob(
    conn: &Connection,
    vault_dir: &Path,
    file_id: &str,
    domain: &str,
    rel_path: &str,
    bytes: &[u8],
) {
    let shard = vault_dir.join(&file_id[..2]);
    std::fs::create_dir_all(&shard).unwrap();
    let blob_path = shard.join(file_id);
    std::fs::write(&blob_path, bytes).unwrap();
    conn.execute(
        "INSERT INTO Files (fileID, domain, relativePath, flags, file) VALUES (?1, ?2, ?3, 1, NULL)",
        rusqlite::params![file_id, domain, rel_path],
    )
    .unwrap();
}

fn build_test_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

fn create_manifest_db(vault_dir: &Path) -> Connection {
    std::fs::create_dir_all(vault_dir).unwrap();
    let manifest_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>IsEncrypted</key>
    <false/>
    <key>Lockdown</key>
    <dict>
        <key>DeviceName</key>
        <string>Test iPhone</string>
        <key>ProductType</key>
        <string>iPhone14,3</string>
        <key>ProductVersion</key>
        <string>18.2</string>
        <key>UniqueDeviceID</key>
        <string>00008110-0000000000000001</string>
    </dict>
</dict>
</plist>"#;
    std::fs::write(vault_dir.join("Manifest.plist"), manifest_plist).unwrap();

    let conn = Connection::open(vault_dir.join("Manifest.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
    )
    .unwrap();
    conn
}

#[test]
fn end_to_end_iphone_all_recovery_vectors() {
    let root = std::env::temp_dir().join(format!("recophone_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let live_vault = root.join("usb-snapshot-live").join("00008110-0000000000000001");
    let hist_vault = root.join("historical-pc-vault").join("00008110-0000000000000001");
    let export_dir = root.join("exported-recovery");

    // --- 1. Build Live USB Snapshot ---
    {
        let mconn = create_manifest_db(&live_vault);

        // Vector A: Deleted .zip in "On My iPhone" FileProvider `.Trash`
        let zip_trash = build_test_zip(&[("contracts/agreement.txt", b"Signed contract v2")]);
        add_vault_blob(
            &mconn,
            &live_vault,
            "1111111111111111111111111111111111111111",
            "AppDomainGroup-group.com.apple.FileProvider.LocalStorage",
            "File Provider Storage/.Trash/my_deleted_files.zip",
            &zip_trash,
        );

        // Vector B: Extensionless Safari cache blob that is actually a TRUNCATED / DAMAGED .zip!
        let mut damaged_zip = build_test_zip(&[(
            "inside_damaged_cache/wallet_backup.txt",
            b"RECOVERED_FROM_DAMAGED_ZIP_CACHE_13PROMAX",
        )]);
        damaged_zip.truncate(damaged_zip.len() - 32); // Destroy Central Directory at EOF!
        add_vault_blob(
            &mconn,
            &live_vault,
            "2222222222222222222222222222222222222222",
            "AppDomain-com.apple.mobilesafari",
            "Library/Caches/WebKit/9a8b7c6d5e4f",
            &damaged_zip,
        );

        // Vector C: Real sms.db + sms.db-wal with a DELETED iMessage AND an orphaned PDF attachment!
        let tmp_sms_dir = root.join("tmp_sms");
        std::fs::create_dir_all(&tmp_sms_dir).unwrap();
        let sms_path = tmp_sms_dir.join("sms.db");
        {
            let sconn = Connection::open(&sms_path).unwrap();
            sconn.pragma_update(None, "journal_mode", "WAL").unwrap();
            sconn.pragma_update(None, "secure_delete", "OFF").unwrap();
            sconn
                .execute_batch(
                    "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
                     CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, date REAL, is_from_me INTEGER, handle_id INTEGER);
                     CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT);
                     INSERT INTO handle (ROWID, id) VALUES (1, '+966500001234');
                     INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (1, 'Active hello message', 750000000.0, 1, 1);
                     INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (2, 'DELETED_IMESSAGE_RECOVERY_CODE_9912', 750000100.0, 0, 1);
                     INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (3, 'Keep page non-empty', 750000200.0, 1, 1);",
                )
                .unwrap();
            sconn
                .execute("DELETE FROM message WHERE ROWID = 2", [])
                .unwrap();
            sconn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }
        let sms_bytes = std::fs::read(&sms_path).unwrap();
        add_vault_blob(
            &mconn,
            &live_vault,
            "3333333333333333333333333333333333333333",
            "HomeDomain",
            "Library/SMS/sms.db",
            &sms_bytes,
        );

        // Orphaned PDF attachment in Library/SMS/Attachments (not referenced in `attachment` table!)
        add_vault_blob(
            &mconn,
            &live_vault,
            "4444444444444444444444444444444444444444",
            "MediaDomain",
            "Library/SMS/Attachments/ab/12/orphan_receipt.pdf",
            b"%PDF-1.7\nOrphaned PDF attachment content after SMS deletion",
        );

        // Vector D: Apple Notes NoteStore.sqlite with a soft-deleted gzipped Protobuf note!
        let notes_path = tmp_sms_dir.join("NoteStore.sqlite");
        {
            let nconn = Connection::open(&notes_path).unwrap();
            nconn
                .execute_batch(
                    "CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, ZTITLE1 TEXT, ZSNIPPET TEXT, ZMARKEDFORDELETION INTEGER, ZMODIFICATIONDATE1 REAL, ZNOTEDATA INTEGER);
                     CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZDATA BLOB);",
                )
                .unwrap();
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(b"\x08\x00\x12\x28\x1a\x26\x12\x24TRASHED_APPLE_NOTE_SECRET_ARCHIVE_PW")
                .unwrap();
            let zdata = gz.finish().unwrap();
            nconn
                .execute(
                    "INSERT INTO ZICNOTEDATA (Z_PK, ZDATA) VALUES (10, ?1)",
                    rusqlite::params![zdata],
                )
                .unwrap();
            nconn
                .execute(
                    "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZTITLE1, ZSNIPPET, ZMARKEDFORDELETION, ZMODIFICATIONDATE1, ZNOTEDATA)
                     VALUES (1, 'Deleted Vault Passwords', 'Snippet', 1, 750000500.0, 10)",
                    [],
                )
                .unwrap();
        }
        add_vault_blob(
            &mconn,
            &live_vault,
            "5555555555555555555555555555555555555555",
            "AppDomainGroup-group.com.apple.notes",
            "NoteStore.sqlite",
            &std::fs::read(&notes_path).unwrap(),
        );
    }

    // --- 2. Build Historical PC Vault containing an older .ZIP deleted before the live snapshot ---
    {
        let hconn = create_manifest_db(&hist_vault);
        let old_zip = build_test_zip(&[("old_photos_2025/trip.txt", b"Historical backup zip intact!")]);
        add_vault_blob(
            &hconn,
            &hist_vault,
            "6666666666666666666666666666666666666666",
            "AppDomainGroup-group.com.apple.FileProvider.LocalStorage",
            "File Provider Storage/old_trip_archive_2025.zip",
            &old_zip,
        );
    }

    // --- 3. Run Full RecoPhone Forensic Scan ---
    let opts = ScanOptions {
        vault_paths: vec![live_vault.clone(), hist_vault.clone()],
        backup_password: None,
        include_historical_diff: true,
        include_active_items: false, // Deleted / salvaged + ZIPs only!
        cancel_flag: None,
    };
    let catalog = run_forensic_scan(&opts, Arc::new(|_| {})).expect("scan must succeed");

    assert!(
        catalog.summary.zip_archives_found >= 3,
        "Expected all 3 ZIP archives (Trash ZIP, Magic-byte damaged cache ZIP, Historical PC Vault ZIP), got {}",
        catalog.summary.zip_archives_found
    );

    // Verify Trash ZIP
    assert!(catalog.items.iter().any(|i| {
        i.category == DataCategory::ZipAndArchive
            && i.origin == RecoveryOrigin::SoftDeletedTrash
            && i.title.contains("my_deleted_files.zip")
    }));

    // Verify Damaged Extensionless Cache ZIP + extract inner file!
    let damaged_item = catalog
        .items
        .iter()
        .find(|i| {
            i.category == DataCategory::ZipAndArchive
                && i.origin == RecoveryOrigin::MagicByteCarvedBlob
        })
        .expect("Must find extensionless magic-byte salvaged ZIP");
    let single_member_out = root.join("wallet_backup_extracted.txt");
    export_single_zip_member(
        damaged_item,
        "inside_damaged_cache/wallet_backup.txt",
        &single_member_out,
        None,
    )
    .expect("Must salvage inner file from damaged ZIP");
    assert_eq!(
        std::fs::read(&single_member_out).unwrap(),
        b"RECOVERED_FROM_DAMAGED_ZIP_CACHE_13PROMAX"
    );

    // Verify Orphaned SMS PDF Attachment
    assert!(catalog.items.iter().any(|i| {
        i.category == DataCategory::Document
            && i.origin == RecoveryOrigin::OrphanedCacheOrAttachment
            && i.title.contains("orphan_receipt.pdf")
    }));

    // Verify Binary-Carved Deleted iMessage from sms.db B-tree freeblock!
    assert!(catalog.items.iter().any(|i| {
        i.category == DataCategory::Message
            && i.title.contains("DELETED_IMESSAGE_RECOVERY_CODE_9912")
    }));

    // Verify Trashed Gzipped Protobuf Apple Note
    assert!(catalog.items.iter().any(|i| {
        i.category == DataCategory::Note && i.title.contains("Deleted Vault Passwords")
    }));

    // Verify Historical PC Backup Vault Diff ZIP
    assert!(catalog.items.iter().any(|i| {
        i.category == DataCategory::ZipAndArchive
            && i.origin == RecoveryOrigin::HistoricalVaultDiff
            && i.title.contains("old_trip_archive_2025.zip")
    }));

    // --- 4. Test Safe Export & Forensic HTML/JSON Manifest + Chat Transcript & vCard ---
    let mut items_for_export = catalog.items.clone();
    let mut extra_contact = std::collections::BTreeMap::new();
    extra_contact.insert("first_name".into(), "Alex".into());
    extra_contact.insert("last_name".into(), "Rivera".into());
    extra_contact.insert("phones".into(), "+15550199".into());
    items_for_export.push(recophone_types::RecoveredItem {
        id: "test:contact:1".into(),
        category: DataCategory::ContactAndCall,
        origin: RecoveryOrigin::ActiveLive,
        is_deleted_or_recovered: false,
        confidence: 1.0,
        title: "Alex Rivera".into(),
        subtitle: None,
        domain: "HomeDomain".into(),
        original_path: "Library/AddressBook/AddressBook.sqlitedb".into(),
        size_bytes: 20,
        timestamp: Some(1_700_000_000),
        vault_id: "test".into(),
        vault_label: "Test".into(),
        payload: recophone_types::RecoveredPayload::StructuredRecord {
            db_domain: "HomeDomain".into(),
            db_path: "Library/AddressBook/AddressBook.sqlitedb".into(),
            table_or_source: "ABPerson".into(),
            page_or_frame_info: None,
            sender_or_author: Some("Alex Rivera".into()),
            recipient_or_chat: None,
            title_or_subject: None,
            body_text: "Alex Rivera — +15550199".into(),
            extra_fields: extra_contact,
        },
    });

    let rep = export_recovered_items(&items_for_export, &export_dir, None).expect("export must succeed");
    assert!(rep.exported_files_count >= 4);
    assert!(rep.exported_records_count >= 3);
    assert!(Path::new(&rep.manifest_json_path).is_file());
    assert!(Path::new(&rep.html_report_path).is_file());
    let vcf = rep.vcf_path.as_deref().expect("vcf_path must be generated");
    assert!(std::fs::read_to_string(vcf).unwrap().contains("TEL;TYPE=CELL:+15550199"));
    let chat_html = rep
        .chat_transcript_path
        .as_deref()
        .expect("chat_transcript_path must be generated");
    assert!(std::fs::read_to_string(chat_html)
        .unwrap()
        .contains("DELETED_IMESSAGE_RECOVERY_CODE_9912"));

    let _ = std::fs::remove_dir_all(&root);
}
