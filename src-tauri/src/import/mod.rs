use crate::crypto::{cipher, ActiveVaultKeys};
use crate::error::{TraceVaultError, VaultResult};
use crate::integrity::{self, audit};
use crate::models::ImportJobRecord;
use crate::parsers::{self, ParsedExport, ParsedParticipant};
use crate::storage::{self, archive::ArchiveSafetyLimits, VaultPaths};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Import an official WhatsApp or Instagram export file (ZIP, TXT, JSON, HTML) or folder transactionally.
/// - Preserves original file byte-for-byte in encrypted storage (`Vault/Originals/<Platform>/`).
/// - Safely extracts ZIPs with ZIP-bomb & path-traversal defenses into an ephemeral staging dir.
/// - Deduplicates messages deterministically so re-importing never duplicates records.
/// - Encrypts available attachments with XChaCha20-Poly1305.
/// - Updates FTS5 search index inside the encrypted DB.
/// - Generates a fresh Ed25519-signed integrity manifest and hash-chained audit event.
pub fn run_import(
    conn: &mut Connection,
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
    source_path: &Path,
    platform_hint: &str, // "auto" | "whatsapp" | "instagram"
) -> VaultResult<ImportJobRecord> {
    if !source_path.exists() {
        return Err(TraceVaultError::NotFound(format!(
            "Import source path not found: {}",
            source_path.display()
        )));
    }

    let job_id = format!("imp-{}", uuid::Uuid::new_v4());
    let started_at = chrono::Utc::now().to_rfc3339();
    let source_path_str = source_path.display().to_string();

    let platform = if platform_hint == "auto" {
        parsers::detect_platform_from_path(source_path)?.ok_or_else(|| {
            TraceVaultError::Import(
                "Could not automatically detect export platform. Please select WhatsApp or Instagram explicitly.".into(),
            )
        })?
    } else if platform_hint == "whatsapp" || platform_hint == "instagram" {
        platform_hint.to_string()
    } else {
        return Err(TraceVaultError::InvalidInput(format!(
            "Unsupported platform: {}",
            platform_hint
        )));
    };

    conn.execute(
        "INSERT INTO import_jobs (id, platform, source_path, status, started_at)
         VALUES (?1, ?2, ?3, 'running', ?4)",
        params![job_id, platform, source_path_str, started_at],
    )?;

    match execute_import_inner(conn, paths, keys, &job_id, source_path, &platform, &started_at) {
        Ok(record) => Ok(record),
        Err(e) => {
            let finished_at = chrono::Utc::now().to_rfc3339();
            let err_msg = e.to_string();
            let _ = conn.execute(
                "UPDATE import_jobs SET status = 'failed', finished_at = ?1, errors_count = errors_count + 1, summary = ?2 WHERE id = ?3",
                params![finished_at, err_msg, job_id],
            );
            let _ = conn.execute(
                "INSERT INTO import_errors (id, import_job_id, severity, location, message, created_at)
                 VALUES (?1, ?2, 'error', ?3, ?4, ?5)",
                params![
                    format!("ie-{}", uuid::Uuid::new_v4()),
                    job_id,
                    source_path_str,
                    err_msg,
                    finished_at
                ],
            );
            let _ = audit::record_audit_event(
                conn,
                keys,
                "IMPORT_FAILED",
                Some(&job_id),
                json!({ "platform": platform, "reason": err_msg }),
            );
            Err(e)
        }
    }
}

fn execute_import_inner(
    conn: &mut Connection,
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
    job_id: &str,
    source_path: &Path,
    platform: &str,
    started_at: &str,
) -> VaultResult<ImportJobRecord> {
    // 1. Preserve original file byte-for-byte encrypted if source is a file
    let source_file_id = format!("src-{}", uuid::Uuid::new_v4());
    let orig_filename = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export")
        .to_string();

    let (orig_rel_path, orig_sha256, orig_plain_size, orig_enc_size) = if source_path.is_file() {
        storage::store_encrypted_original(paths, keys, platform, &source_file_id, source_path)?
    } else {
        // Directory import: hash a deterministic listing descriptor as provenance anchor
        let marker = format!("directory-import:{}:{}", platform, source_path.display());
        let sha = cipher::sha256_bytes(marker.as_bytes());
        ("Originals/directory-reference".into(), sha, 0, 0)
    };

    // 2. If ZIP archive, safely extract to an ephemeral staging dir (auto-cleaned on drop)
    let mut _temp_guard: Option<TempDirGuard> = None;
    let parse_root: PathBuf = if source_path.is_file()
        && source_path
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| e.eq_ignore_ascii_case("zip"))
            .unwrap_or(false)
    {
        let staging = paths
            .root
            .join(".staging")
            .join(format!("extract-{}", uuid::Uuid::new_v4()));
        storage::archive::safe_extract_zip(source_path, &staging, ArchiveSafetyLimits::default())?;
        _temp_guard = Some(TempDirGuard(staging.clone()));
        staging
    } else {
        source_path.to_path_buf()
    };

    // 3. Parse using platform parser
    let parsed: ParsedExport = match platform {
        "whatsapp" => parsers::whatsapp::parse_whatsapp_export(&parse_root, Some(&orig_filename))?,
        "instagram" => parsers::instagram::parse_instagram_export(&parse_root)?,
        _ => return Err(TraceVaultError::Import("Unsupported platform".into())),
    };

    // 4. Commit all records inside a single SQLite transaction for full atomicity
    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO source_files (id, platform, original_filename, original_path, encrypted_rel_path, sha256, size_bytes, encrypted_size_bytes, imported_at, provenance_note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            source_file_id,
            platform,
            orig_filename,
            source_path.display().to_string(),
            orig_rel_path,
            orig_sha256,
            orig_plain_size as i64,
            orig_enc_size as i64,
            started_at,
            format!("Official {} user-provided export", platform)
        ],
    )?;

    let mut convs_imported = 0i64;
    let mut msgs_imported = 0i64;
    let mut msgs_skipped = 0i64;
    let mut atts_imported = 0i64;
    let mut atts_missing = 0i64;
    let mut errors_count = 0i64;

    // Persist parser warnings
    for w in &parsed.warnings {
        errors_count += 1;
        tx.execute(
            "INSERT INTO import_errors (id, import_job_id, severity, location, message, created_at)
             VALUES (?1, ?2, 'warning', ?3, ?4, ?5)",
            params![
                format!("ie-{}", uuid::Uuid::new_v4()),
                job_id,
                w.location,
                w.message,
                started_at
            ],
        )?;
    }

    // Upsert standalone contacts (e.g., Instagram followers/following)
    for sc in &parsed.standalone_contacts {
        let _ = upsert_contact(&tx, platform, sc, &source_file_id, started_at)?;
    }

    for conv in &parsed.conversations {
        let conv_id = upsert_conversation(
            &tx,
            platform,
            conv.external_thread_id.as_deref(),
            &conv.title,
            conv.is_group,
            &source_file_id,
            started_at,
        )?;
        convs_imported += 1;

        let mut contact_cache: HashMap<String, String> = HashMap::new();
        for p in &conv.participants {
            let cid = upsert_contact(&tx, platform, p, &source_file_id, started_at)?;
            contact_cache.insert(p.display_name.clone(), cid.clone());
            tx.execute(
                "INSERT OR IGNORE INTO conversation_participants (conversation_id, contact_id, role, joined_at)
                 VALUES (?1, ?2, 'member', ?3)",
                params![conv_id, cid, p.observed_at],
            )?;
        }

        let mut first_ts: Option<String> = None;
        let mut last_ts: Option<String> = None;

        for msg in &conv.messages {
            let sender_id = match &msg.sender_display_name {
                Some(name) => {
                    if let Some(cid) = contact_cache.get(name) {
                        Some(cid.clone())
                    } else {
                        let p = ParsedParticipant {
                            display_name: name.clone(),
                            username: None,
                            phone_number: None,
                            platform_user_id: None,
                            observed_at: msg.normalized_timestamp.clone(),
                        };
                        let cid = upsert_contact(&tx, platform, &p, &source_file_id, started_at)?;
                        contact_cache.insert(name.clone(), cid.clone());
                        tx.execute(
                            "INSERT OR IGNORE INTO conversation_participants (conversation_id, contact_id, role, joined_at)
                             VALUES (?1, ?2, 'member', ?3)",
                            params![conv_id, cid, msg.normalized_timestamp],
                        )?;
                        Some(cid)
                    }
                }
                None => None,
            };

            let dedupe_hash = compute_message_dedupe_hash(platform, &conv_id, msg);
            let exists: Option<String> = tx
                .query_row(
                    "SELECT id FROM messages WHERE dedupe_hash = ?1",
                    params![dedupe_hash],
                    |r| r.get(0),
                )
                .optional()?;

            if exists.is_some() {
                msgs_skipped += 1;
                continue;
            }

            let msg_id = format!("msg-{}", uuid::Uuid::new_v4());
            tx.execute(
                "INSERT INTO messages (
                    id, original_message_id, conversation_id, platform, sender_id,
                    sender_display_name, original_timestamp_text, normalized_timestamp,
                    timezone_info, message_type, text_content, source_file_id,
                    imported_at, provenance_note, dedupe_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    msg_id,
                    msg.original_message_id,
                    conv_id,
                    platform,
                    sender_id,
                    msg.sender_display_name,
                    msg.original_timestamp_text,
                    msg.normalized_timestamp,
                    msg.timezone_info,
                    msg.message_type,
                    msg.text_content,
                    source_file_id,
                    started_at,
                    msg.provenance_note,
                    dedupe_hash
                ],
            )?;

            // Index into encrypted SQLCipher FTS5 table
            tx.execute(
                "INSERT INTO messages_fts (message_id, conversation_id, platform, sender_display_name, text_content)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    msg_id,
                    conv_id,
                    platform,
                    msg.sender_display_name.as_deref().unwrap_or(""),
                    msg.text_content.as_deref().unwrap_or("")
                ],
            )?;

            if let Some(ref nts) = msg.normalized_timestamp {
                if first_ts.as_ref().map(|f| nts < f).unwrap_or(true) {
                    first_ts = Some(nts.clone());
                }
                if last_ts.as_ref().map(|l| nts > l).unwrap_or(true) {
                    last_ts = Some(nts.clone());
                }
            }

            // Attachments
            let stable_owner = sender_id.as_deref().unwrap_or(&conv_id);
            for att in &msg.attachments {
                let att_id = format!("att-{}", uuid::Uuid::new_v4());
                if !att.is_missing {
                    if let Some(ref media_src) = att.relative_source_path {
                        if media_src.is_file() {
                            let (rel, sha, plain_sz, _enc_sz) = storage::store_encrypted_media(
                                paths,
                                keys,
                                platform,
                                stable_owner,
                                &att_id,
                                media_src,
                            )?;
                            tx.execute(
                                "INSERT INTO attachments (
                                    id, message_id, conversation_id, platform, media_type,
                                    original_filename, mime_type, size_bytes, sha256,
                                    is_missing, missing_reason, encrypted_rel_path,
                                    integrity_status, source_file_id, created_at
                                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, NULL, ?10, 'verified', ?11, ?12)",
                                params![
                                    att_id,
                                    msg_id,
                                    conv_id,
                                    platform,
                                    att.media_type,
                                    att.original_filename,
                                    att.mime_type,
                                    plain_sz as i64,
                                    sha,
                                    rel,
                                    source_file_id,
                                    msg.normalized_timestamp.as_deref().unwrap_or(started_at)
                                ],
                            )?;
                            atts_imported += 1;
                            continue;
                        }
                    }
                }

                // Missing or omitted attachment: record explicitly, NEVER pretend it was preserved
                tx.execute(
                    "INSERT INTO attachments (
                        id, message_id, conversation_id, platform, media_type,
                        original_filename, mime_type, size_bytes, sha256,
                        is_missing, missing_reason, encrypted_rel_path,
                        integrity_status, source_file_id, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, 1, ?8, NULL, 'missing', ?9, ?10)",
                    params![
                        att_id,
                        msg_id,
                        conv_id,
                        platform,
                        att.media_type,
                        att.original_filename,
                        att.mime_type,
                        att.missing_reason
                            .as_deref()
                            .unwrap_or("Attachment unavailable in source export"),
                        source_file_id,
                        msg.normalized_timestamp.as_deref().unwrap_or(started_at)
                    ],
                )?;
                atts_missing += 1;
            }

            // Shared content (Instagram reels/posts/links)
            for sc in &msg.shared_contents {
                tx.execute(
                    "INSERT INTO shared_content (id, message_id, content_type, source_url, title, owner_handle, note)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        format!("sh-{}", uuid::Uuid::new_v4()),
                        msg_id,
                        sc.content_type,
                        sc.source_url,
                        sc.title,
                        sc.owner_handle,
                        sc.note
                    ],
                )?;
            }

            msgs_imported += 1;
        }

        tx.execute(
            "UPDATE conversations
             SET first_message_at = CASE WHEN first_message_at IS NULL OR (?1 IS NOT NULL AND ?1 < first_message_at) THEN ?1 ELSE first_message_at END,
                 last_message_at  = CASE WHEN last_message_at  IS NULL OR (?2 IS NOT NULL AND ?2 > last_message_at)  THEN ?2 ELSE last_message_at  END,
                 updated_at = ?3
             WHERE id = ?4",
            params![first_ts, last_ts, started_at, conv_id],
        )?;
    }

    let finished_at = chrono::Utc::now().to_rfc3339();
    let status = if errors_count > 0 {
        "completed_with_warnings"
    } else {
        "completed"
    };
    let summary = format!(
        "Imported {} conversation(s), {} new message(s) ({} duplicate skipped), {} media file(s) ({} missing/omitted).",
        convs_imported, msgs_imported, msgs_skipped, atts_imported, atts_missing
    );

    tx.execute(
        "UPDATE import_jobs
         SET status = ?1, finished_at = ?2, conversations_imported = ?3,
             messages_imported = ?4, messages_skipped_duplicate = ?5,
             attachments_imported = ?6, attachments_missing = ?7,
             errors_count = ?8, original_sha256 = ?9, summary = ?10
         WHERE id = ?11",
        params![
            status,
            finished_at,
            convs_imported,
            msgs_imported,
            msgs_skipped,
            atts_imported,
            atts_missing,
            errors_count,
            orig_sha256,
            summary,
            job_id
        ],
    )?;

    tx.commit()?;

    // Generate updated signed integrity manifest & audit event
    let _ = integrity::generate_signed_manifest(conn, paths, keys)?;
    audit::record_audit_event(
        conn,
        keys,
        "IMPORT_COMPLETED",
        Some(job_id),
        json!({
            "platform": platform,
            "source_file_id": source_file_id,
            "original_sha256": orig_sha256,
            "conversations_imported": convs_imported,
            "messages_imported": msgs_imported,
            "messages_skipped_duplicate": msgs_skipped,
            "attachments_imported": atts_imported,
            "attachments_missing": atts_missing
        }),
    )?;

    Ok(ImportJobRecord {
        id: job_id.to_string(),
        platform: platform.to_string(),
        source_path: source_path.display().to_string(),
        status: status.to_string(),
        started_at: started_at.to_string(),
        finished_at: Some(finished_at),
        conversations_imported: convs_imported,
        messages_imported: msgs_imported,
        messages_skipped_duplicate: msgs_skipped,
        attachments_imported: atts_imported,
        attachments_missing: atts_missing,
        errors_count,
        original_sha256: Some(orig_sha256),
        summary: Some(summary),
    })
}

fn upsert_contact(
    tx: &Connection,
    platform: &str,
    p: &ParsedParticipant,
    source_file_id: &str,
    now: &str,
) -> VaultResult<String> {
    // Match strictly within the SAME platform (never merge across platforms automatically!)
    let existing: Option<(String, String, Option<String>)> = tx
        .query_row(
            "SELECT id, display_name, username FROM contacts
             WHERE platform = ?1 AND (
                 (platform_user_id IS NOT NULL AND platform_user_id = ?2)
                 OR (username IS NOT NULL AND username = ?3)
                 OR display_name = ?4
             ) LIMIT 1",
            params![platform, p.platform_user_id, p.username, p.display_name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    if let Some((cid, old_display, old_user)) = existing {
        // Record identity history if display_name or username changed
        if old_display != p.display_name {
            tx.execute(
                "INSERT INTO contact_identity_history (id, contact_id, field_name, old_value, new_value, observed_at, source_file_id)
                 VALUES (?1, ?2, 'display_name', ?3, ?4, ?5, ?6)",
                params![
                    format!("cih-{}", uuid::Uuid::new_v4()),
                    cid,
                    old_display,
                    p.display_name,
                    p.observed_at.as_deref().unwrap_or(now),
                    source_file_id
                ],
            )?;
        }
        if let Some(ref new_u) = p.username {
            if old_user.as_deref() != Some(new_u.as_str()) {
                tx.execute(
                    "INSERT INTO contact_identity_history (id, contact_id, field_name, old_value, new_value, observed_at, source_file_id)
                     VALUES (?1, ?2, 'username', ?3, ?4, ?5, ?6)",
                    params![
                        format!("cih-{}", uuid::Uuid::new_v4()),
                        cid,
                        old_user,
                        new_u,
                        p.observed_at.as_deref().unwrap_or(now),
                        source_file_id
                    ],
                )?;
            }
        }
        tx.execute(
            "UPDATE contacts
             SET display_name = ?1,
                 username = COALESCE(?2, username),
                 phone_number = COALESCE(?3, phone_number),
                 last_observed_at = COALESCE(?4, last_observed_at),
                 updated_at = ?5
             WHERE id = ?6",
            params![p.display_name, p.username, p.phone_number, p.observed_at, now, cid],
        )?;
        Ok(cid)
    } else {
        let cid = format!("cnt-{}", uuid::Uuid::new_v4());
        let obs = p.observed_at.as_deref().unwrap_or(now);
        tx.execute(
            "INSERT INTO contacts (
                id, platform, display_name, username, phone_number, platform_user_id,
                first_observed_at, last_observed_at, source_file_id, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                cid,
                platform,
                p.display_name,
                p.username,
                p.phone_number,
                p.platform_user_id,
                obs,
                obs,
                source_file_id,
                now,
                now
            ],
        )?;
        Ok(cid)
    }
}

fn upsert_conversation(
    tx: &Connection,
    platform: &str,
    external_thread_id: Option<&str>,
    title: &str,
    is_group: bool,
    source_file_id: &str,
    now: &str,
) -> VaultResult<String> {
    if let Some(ext) = external_thread_id {
        if let Some(existing_id) = tx
            .query_row(
                "SELECT id FROM conversations WHERE platform = ?1 AND external_thread_id = ?2 LIMIT 1",
                params![platform, ext],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(existing_id);
        }
    }

    let id = format!("conv-{}", uuid::Uuid::new_v4());
    tx.execute(
        "INSERT INTO conversations (id, platform, external_thread_id, title, is_group, source_file_id, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            platform,
            external_thread_id,
            title,
            if is_group { 1 } else { 0 },
            source_file_id,
            now,
            now
        ],
    )?;
    Ok(id)
}

fn compute_message_dedupe_hash(
    platform: &str,
    conv_id: &str,
    msg: &parsers::ParsedMessage,
) -> String {
    let mut payload = String::new();
    payload.push_str(platform);
    payload.push('|');
    payload.push_str(conv_id);
    payload.push('|');
    payload.push_str(msg.original_message_id.as_deref().unwrap_or(""));
    payload.push('|');
    payload.push_str(msg.sender_display_name.as_deref().unwrap_or(""));
    payload.push('|');
    payload.push_str(&msg.original_timestamp_text);
    payload.push('|');
    payload.push_str(&msg.message_type);
    payload.push('|');
    payload.push_str(msg.text_content.as_deref().unwrap_or(""));
    for a in &msg.attachments {
        payload.push('|');
        payload.push_str(&a.original_filename);
    }
    for s in &msg.shared_contents {
        payload.push('|');
        payload.push_str(&s.source_url);
    }
    cipher::sha256_bytes(payload.as_bytes())
}

/// Scans `Import_Inbox/WhatsApp` and `Import_Inbox/Instagram` for new files not yet imported (by SHA-256).
pub fn scan_and_import_inbox(
    conn: &mut Connection,
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
) -> VaultResult<Vec<ImportJobRecord>> {
    let mut results = Vec::new();
    for platform in ["whatsapp", "instagram"] {
        let inbox = paths.import_inbox_dir(platform);
        if !inbox.exists() {
            continue;
        }
        for entry in std::fs::read_dir(&inbox)? {
            let entry = entry?;
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let (sha, _) = cipher::sha256_file(&p)?;
            let already: Option<String> = conn
                .query_row(
                    "SELECT id FROM source_files WHERE sha256 = ?1 LIMIT 1",
                    params![sha],
                    |r| r.get(0),
                )
                .optional()?;
            if already.is_some() {
                continue;
            }
            if let Ok(rec) = run_import(conn, paths, keys, &p, platform) {
                results.push(rec);
            }
        }
    }
    Ok(results)
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
