use std::fs::{self, File};
use std::io::Write;
use tempfile::TempDir;
use tracevault_lib::{
    backup,
    crypto::{self, cipher, recovery},
    db::{self, queries},
    import,
    integrity::{self, audit},
    models::SearchQuery,
    parsers::{instagram, whatsapp},
    report,
    storage::{
        archive::{safe_extract_zip, sanitize_archive_rel_path, ArchiveSafetyLimits},
        VaultPaths,
    },
};
use zip::write::SimpleFileOptions;

const TEST_PW: &str = "TraceVault#StrongPass2026!";
const NEW_PW: &str = "RotatedVault#NewPass9999!";

#[test]
fn test_password_strength_and_argon2id_unlock_and_recovery() {
    assert!(crypto::validate_master_password("short").is_err());
    assert!(crypto::validate_master_password("alllowercasepassword").is_err());
    assert!(crypto::validate_master_password(TEST_PW).is_ok());

    let (header, keys, recovery_key) = crypto::initialize_vault_keys(TEST_PW).unwrap();

    // Correct password unlocks
    let unlocked = crypto::unlock_with_password(&header, TEST_PW).unwrap();
    assert_eq!(unlocked.vmk_ref(), keys.vmk_ref());

    // Wrong password fails
    assert!(crypto::unlock_with_password(&header, "WrongPassword#12345").is_err());

    // Recovery key checksum validation
    assert!(recovery::parse_recovery_key(&recovery_key).is_ok());
    let mut bad_rec = recovery_key.clone();
    bad_rec.replace_range(bad_rec.len() - 1.., if bad_rec.ends_with('0') { "1" } else { "0" });
    assert!(recovery::parse_recovery_key(&bad_rec).is_err());

    // Recover vault with recovery key & new password
    let (updated_header, recovered_keys) =
        crypto::recover_with_recovery_key(&header, &recovery_key, NEW_PW).unwrap();
    assert_eq!(recovered_keys.vmk_ref(), keys.vmk_ref());
    assert_eq!(updated_header.key_version, 2);

    // Old password no longer works, new password works
    assert!(crypto::unlock_with_password(&updated_header, TEST_PW).is_err());
    assert!(crypto::unlock_with_password(&updated_header, NEW_PW).is_ok());
}

#[test]
fn test_xchacha20_file_encryption_and_tamper_detection() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("evidence.bin");
    let enc = dir.path().join("evidence.bin.enc");
    let dec = dir.path().join("evidence.dec");

    let payload = b"Synthetic confidential evidence payload \xF0\x9F\x94\x92 ".repeat(4000);
    fs::write(&src, &payload).unwrap();

    let key = [0x42u8; 32];
    let aad = b"media:whatsapp:att-1";
    let (sha, plain_sz, _enc_sz) = cipher::encrypt_file(&key, &src, &enc, aad).unwrap();
    assert_eq!(plain_sz as usize, payload.len());
    assert_eq!(sha, cipher::sha256_bytes(&payload));

    // Decrypt with correct key and AAD
    let dec_sha = cipher::decrypt_file_to_path(&key, &enc, &dec, aad).unwrap();
    assert_eq!(dec_sha, sha);
    assert_eq!(fs::read(&dec).unwrap(), payload);

    // Wrong AAD fails authentication
    assert!(cipher::decrypt_file_to_vec(&key, &enc, b"wrong-aad").is_err());

    // Tampered ciphertext byte fails authentication
    let mut tampered = fs::read(&enc).unwrap();
    let last = tampered.len() - 5;
    tampered[last] ^= 0x01;
    fs::write(&enc, &tampered).unwrap();
    assert!(cipher::decrypt_file_to_vec(&key, &enc, aad).is_err());
}

#[test]
fn test_zip_bomb_and_path_traversal_protection() {
    assert!(sanitize_archive_rel_path("../evil.txt").is_err());
    assert!(sanitize_archive_rel_path("a/../../etc/passwd").is_err());
    assert!(sanitize_archive_rel_path("C:\\Windows\\System32\\cmd.exe").is_err());
    assert!(sanitize_archive_rel_path("folder/CON.txt").is_err());
    assert!(sanitize_archive_rel_path("normal/chat.txt").is_ok());

    let dir = TempDir::new().unwrap();
    let zip_path = dir.path().join("bomb.zip");
    {
        let file = File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file("zeros.txt", SimpleFileOptions::default()).unwrap();
        // 3 MiB of zeros compresses to a few KB -> triggers compression ratio & total limit
        let zeros = vec![0u8; 3 * 1024 * 1024];
        zip.write_all(&zeros).unwrap();
        zip.finish().unwrap();
    }

    let extract_dir = dir.path().join("out");
    let strict_limits = ArchiveSafetyLimits {
        max_entries: 100,
        max_single_file_bytes: 2 * 1024 * 1024,
        max_total_bytes: 2 * 1024 * 1024,
        max_compression_ratio: 50.0,
    };
    assert!(safe_extract_zip(&zip_path, &extract_dir, strict_limits).is_err());

    // Corrupt archive rejected
    let corrupt = dir.path().join("corrupt.zip");
    fs::write(&corrupt, b"not a valid zip file").unwrap();
    assert!(safe_extract_zip(&corrupt, &extract_dir, ArchiveSafetyLimits::default()).is_err());
}

#[test]
fn test_whatsapp_and_instagram_parsers() {
    // Synthetic WhatsApp conversation (multi-line, Unicode, system message, attached & omitted media)
    let wa_txt = "\u{FEFF}12/05/2024, 14:30 - Messages and calls are end-to-end encrypted.\n\
12/05/2024, 14:31 - Alice: Hello Bob! 🚀\nSecond line of message.\n\
[12/05/2024, 14:32:10] Bob: <attached: photo_01.jpg>\n\
12/05/2024, 14:33 - Alice: <Media omitted>\n";

    let media_idx = std::collections::HashMap::new();
    let (conv, _warnings) = whatsapp::parse_whatsapp_txt(wa_txt, "Alice & Bob", &media_idx).unwrap();
    assert_eq!(conv.messages.len(), 4);
    assert_eq!(conv.messages[0].message_type, "system");
    assert!(conv.messages[0].sender_display_name.is_none());
    assert_eq!(conv.messages[1].sender_display_name.as_deref(), Some("Alice"));
    assert!(conv.messages[1].text_content.as_ref().unwrap().contains("Second line"));
    assert!(conv.messages[1].text_content.as_ref().unwrap().contains("🚀"));
    assert_eq!(conv.messages[2].attachments.len(), 1);
    assert!(conv.messages[2].attachments[0].is_missing); // photo_01.jpg not in media_idx
    assert_eq!(conv.messages[3].attachments.len(), 1);
    assert!(conv.messages[3].attachments[0].is_missing); // <Media omitted>

    // Synthetic Instagram JSON with Meta Latin-1 UTF-8 mojibake & shared reel URL
    let dir = TempDir::new().unwrap();
    let thread_dir = dir.path().join("messages").join("inbox").join("charlie_123");
    fs::create_dir_all(&thread_dir).unwrap();
    let ig_json = r#"{
      "participants": [{"name": "Charlie"}, {"name": "Dana"}],
      "title": "Charlie",
      "thread_path": "inbox/charlie_123",
      "messages": [
        {
          "sender_name": "Charlie",
          "timestamp_ms": 1715524200000,
          "content": "Check this reel \u00f0\u009f\u0094\u00a5",
          "share": {
            "link": "https://www.instagram.com/reel/SYNTHETIC123/",
            "original_content_owner": "creator_handle",
            "share_text": "Synthetic reel caption"
          }
        }
      ]
    }"#;
    fs::write(thread_dir.join("message_1.json"), ig_json).unwrap();

    let parsed = instagram::parse_instagram_export(dir.path()).unwrap();
    assert_eq!(parsed.conversations.len(), 1);
    let m = &parsed.conversations[0].messages[0];
    assert!(m.text_content.as_ref().unwrap().contains("🔥"));
    assert_eq!(m.shared_contents.len(), 1);
    assert_eq!(m.shared_contents[0].content_type, "reel");
    assert!(m.shared_contents[0].note.contains("not downloaded"));
}

#[test]
fn test_end_to_end_vault_import_dedupe_search_integrity_backup_and_pdf() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::new(tmp.path().join("TraceVault"));
    paths.ensure_structure().unwrap();

    let (header, keys, _rec) = crypto::initialize_vault_keys(TEST_PW).unwrap();
    let mut conn = db::open_encrypted_db(&paths.db_path(), &keys).unwrap();
    db::initialize_schema(&conn).unwrap();

    // Create synthetic WhatsApp ZIP with an image attachment
    let export_zip = tmp.path().join("WhatsApp Chat with SyntheticUser.zip");
    {
        let f = File::create(&export_zip).unwrap();
        let mut z = zip::ZipWriter::new(f);
        z.start_file("_chat.txt", SimpleFileOptions::default()).unwrap();
        z.write_all(
            b"[12/05/2024, 10:00:00] SyntheticUser: Confidential forensic keyword alpha\n\
              [12/05/2024, 10:01:00] Me: <attached: evidence.png>\n",
        )
        .unwrap();
        z.start_file("evidence.png", SimpleFileOptions::default()).unwrap();
        z.write_all(b"\x89PNG\r\n\x1a\nSYNTHETIC_IMAGE_BYTES").unwrap();
        z.finish().unwrap();
    }

    // 1. Import
    let job1 = import::run_import(&mut conn, &paths, &keys, &export_zip, "whatsapp").unwrap();
    assert_eq!(job1.messages_imported, 2);
    assert_eq!(job1.attachments_imported, 1);
    assert_eq!(job1.messages_skipped_duplicate, 0);

    // 2. Duplicate re-import skips existing messages cleanly
    let job2 = import::run_import(&mut conn, &paths, &keys, &export_zip, "whatsapp").unwrap();
    assert_eq!(job2.messages_imported, 0);
    assert_eq!(job2.messages_skipped_duplicate, 2);

    // 3. Verify database is encrypted at rest (plaintext keyword NOT present in raw vault.db.enc)
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let raw_db_bytes = fs::read(paths.db_path()).unwrap();
    let needle = b"Confidential forensic keyword alpha";
    assert!(
        !raw_db_bytes.windows(needle.len()).any(|w| w == needle),
        "SECURITY FAILURE: Plaintext message leaked into unencrypted DB file!"
    );

    // 4. Offline FTS5 search works while unlocked
    let hits = queries::search_messages(
        &conn,
        &SearchQuery {
            query: "forensic keyword".into(),
            platform: "all".into(),
            contact_id: None,
            date_from: None,
            date_to: None,
            message_type: None,
            has_attachment: None,
            source_file_id: None,
            limit: 50,
            offset: 0,
        },
    )
    .unwrap();
    assert_eq!(hits.len(), 1);

    // 5. Integrity verification passes
    let rep = integrity::verify_vault_integrity(&conn, &paths, &header, &keys).unwrap();
    assert_eq!(rep.overall_status, "passed");
    assert!(rep.manifest_signature_valid);
    assert!(rep.audit_chain_valid);
    assert!(rep.missing_files.is_empty());
    assert!(rep.modified_files.is_empty());

    // 6. Encrypted backup & restore test
    let bkp = backup::create_encrypted_backup(&conn, &paths, &keys, "full", None).unwrap();
    assert_eq!(bkp.status, "verified");
    let restore = backup::test_backup_restore(&conn, &header, &keys, &bkp.id).unwrap();
    assert!(restore.passed);
    assert!(restore.db_decryption_ok);
    assert!(restore.manifest_signature_ok);

    // 7. PDF Evidence Report generation
    let convs = queries::list_conversations(&conn, None).unwrap();
    assert_eq!(convs.len(), 1);
    let pdf_res =
        report::generate_conversation_pdf_report(&conn, &paths, &header, &keys, &convs[0].id, None)
            .unwrap();
    assert!(std::path::Path::new(&pdf_res.output_path).exists());
    assert_eq!(pdf_res.message_count, 2);

    // 8. Tamper detection: corrupt an audit row and verify chain fails
    conn.execute(
        "UPDATE audit_events SET event_type = 'TAMPERED' WHERE seq_num = 1",
        [],
    )
    .unwrap();
    let (chain_ok, _) = audit::verify_audit_chain(&conn, &keys).unwrap();
    assert!(!chain_ok);
}
