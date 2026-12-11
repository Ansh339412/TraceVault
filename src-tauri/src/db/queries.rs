use crate::error::VaultResult;
use crate::models::{
    AttachmentRecord, AuditEventRecord, BackupJobRecord, ContactRecord, ConversationSummary,
    DashboardStats, IdentityHistoryEntry, ImportErrorRecord, ImportJobRecord, MessageRecord,
    ScheduledJobRecord, SearchQuery, SearchResultItem, SecurityAlert, SharedContentRecord,
};
use crate::storage::VaultPaths;
use rusqlite::{params, Connection, OptionalExtension};

pub fn get_setting(conn: &Connection, key: &str) -> VaultResult<Option<String>> {
    let val = conn
        .query_row(
            "SELECT value FROM vault_settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(val)
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> VaultResult<()> {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO vault_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now],
    )?;
    Ok(())
}

pub fn get_dashboard_stats(conn: &Connection, paths: &VaultPaths) -> VaultResult<DashboardStats> {
    let total_contacts: i64 =
        conn.query_row("SELECT COUNT(*) FROM contacts", [], |r| r.get(0))?;
    let whatsapp_conversations: i64 = conn.query_row(
        "SELECT COUNT(*) FROM conversations WHERE platform = 'whatsapp'",
        [],
        |r| r.get(0),
    )?;
    let instagram_conversations: i64 = conn.query_row(
        "SELECT COUNT(*) FROM conversations WHERE platform = 'instagram'",
        [],
        |r| r.get(0),
    )?;
    let total_messages: i64 =
        conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
    let media_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM attachments WHERE is_missing = 0",
        [],
        |r| r.get(0),
    )?;

    let latest_import: Option<(String, String)> = conn
        .query_row(
            "SELECT started_at, status FROM import_jobs ORDER BY started_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let next_scheduled_check: Option<String> = conn
        .query_row(
            "SELECT next_run_at FROM scheduled_jobs WHERE enabled = 1 AND next_run_at IS NOT NULL ORDER BY next_run_at ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;

    let last_backup: Option<(String, String)> = conn
        .query_row(
            "SELECT created_at, status FROM backup_jobs ORDER BY created_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let last_integrity_at: Option<String> = get_setting(conn, "last_integrity_check_at")?;
    let last_integrity_status: Option<String> = get_setting(conn, "last_integrity_status")?;

    let mut security_alerts = Vec::new();
    let now = chrono::Utc::now().to_rfc3339();

    if last_backup.is_none() && total_messages > 0 {
        security_alerts.push(SecurityAlert {
            id: "alert-no-backup".into(),
            severity: "warning".into(),
            title: "No encrypted backup recorded".into(),
            description: "Archive contains records but no verified encrypted backup has been created yet.".into(),
            created_at: now.clone(),
        });
    }

    if let Some(ref status) = last_integrity_status {
        if status != "passed" {
            security_alerts.push(SecurityAlert {
                id: "alert-integrity".into(),
                severity: "critical".into(),
                title: "Integrity verification flagged issues".into(),
                description: "Review the Integrity Verification Center immediately to inspect missing or modified items.".into(),
                created_at: last_integrity_at.clone().unwrap_or_else(|| now.clone()),
            });
        }
    }

    let missing_attachments: i64 = conn.query_row(
        "SELECT COUNT(*) FROM attachments WHERE is_missing = 1",
        [],
        |r| r.get(0),
    )?;
    if missing_attachments > 0 {
        security_alerts.push(SecurityAlert {
            id: "alert-missing-media".into(),
            severity: "info".into(),
            title: format!("{} referenced attachment(s) unavailable in source exports", missing_attachments),
            description: "These attachments were referenced in chat exports but not included in the exported archive. Placeholders are preserved.".into(),
            created_at: now,
        });
    }

    Ok(DashboardStats {
        total_contacts,
        whatsapp_conversations,
        instagram_conversations,
        total_messages,
        media_count,
        encrypted_storage_bytes: paths.total_encrypted_storage_bytes(),
        latest_import_at: latest_import.as_ref().map(|x| x.0.clone()),
        latest_import_status: latest_import.map(|x| x.1),
        next_scheduled_check,
        last_backup_at: last_backup.as_ref().map(|x| x.0.clone()),
        last_backup_status: last_backup.map(|x| x.1),
        last_integrity_check_at: last_integrity_at,
        last_integrity_status,
        security_alerts,
    })
}

pub fn list_contacts(conn: &Connection, platform_filter: Option<&str>) -> VaultResult<Vec<ContactRecord>> {
    let sql = if platform_filter.is_some() {
        "SELECT c.id, c.platform, c.display_name, c.username, c.phone_number, c.platform_user_id,
                c.linked_group_id, c.first_observed_at, c.last_observed_at,
                (SELECT COUNT(*) FROM conversation_participants cp WHERE cp.contact_id = c.id) AS conv_cnt,
                (SELECT COUNT(*) FROM messages m WHERE m.sender_id = c.id) AS msg_cnt,
                (SELECT COUNT(*) FROM attachments a JOIN messages m ON a.message_id = m.id WHERE m.sender_id = c.id AND a.is_missing = 0) AS media_cnt
         FROM contacts c
         WHERE c.platform = ?1
         ORDER BY c.display_name COLLATE NOCASE ASC"
    } else {
        "SELECT c.id, c.platform, c.display_name, c.username, c.phone_number, c.platform_user_id,
                c.linked_group_id, c.first_observed_at, c.last_observed_at,
                (SELECT COUNT(*) FROM conversation_participants cp WHERE cp.contact_id = c.id) AS conv_cnt,
                (SELECT COUNT(*) FROM messages m WHERE m.sender_id = c.id) AS msg_cnt,
                (SELECT COUNT(*) FROM attachments a JOIN messages m ON a.message_id = m.id WHERE m.sender_id = c.id AND a.is_missing = 0) AS media_cnt
         FROM contacts c
         ORDER BY c.display_name COLLATE NOCASE ASC"
    };

    let mut stmt = conn.prepare(sql)?;
    let rows = if let Some(pf) = platform_filter {
        stmt.query_map(params![pf], map_contact_row)?
            .collect::<Result<Vec<_>, _>>()?
    } else {
        stmt.query_map([], map_contact_row)?
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut out = Vec::with_capacity(rows.len());
    for mut c in rows {
        let mut hstmt = conn.prepare(
            "SELECT field_name, old_value, new_value, observed_at
             FROM contact_identity_history
             WHERE contact_id = ?1
             ORDER BY observed_at DESC",
        )?;
        c.identity_history = hstmt
            .query_map(params![c.id], |r| {
                Ok(IdentityHistoryEntry {
                    field_name: r.get(0)?,
                    old_value: r.get(1)?,
                    new_value: r.get(2)?,
                    observed_at: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        out.push(c);
    }

    Ok(out)
}

fn map_contact_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContactRecord> {
    Ok(ContactRecord {
        id: r.get(0)?,
        platform: r.get(1)?,
        display_name: r.get(2)?,
        username: r.get(3)?,
        phone_number: r.get(4)?,
        platform_user_id: r.get(5)?,
        linked_group_id: r.get(6)?,
        first_observed_at: r.get(7)?,
        last_observed_at: r.get(8)?,
        conversation_count: r.get(9)?,
        message_count: r.get(10)?,
        media_count: r.get(11)?,
        identity_history: Vec::new(),
    })
}

pub fn link_contacts(conn: &Connection, contact_id_a: &str, contact_id_b: &str) -> VaultResult<String> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT linked_group_id FROM contacts WHERE id IN (?1, ?2) AND linked_group_id IS NOT NULL LIMIT 1",
            params![contact_id_a, contact_id_b],
            |r| r.get(0),
        )
        .optional()?;
    let group_id = existing.unwrap_or_else(|| format!("grp-{}", uuid::Uuid::new_v4()));
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE contacts SET linked_group_id = ?1, updated_at = ?2 WHERE id IN (?3, ?4)",
        params![group_id, now, contact_id_a, contact_id_b],
    )?;
    Ok(group_id)
}

pub fn unlink_contact(conn: &Connection, contact_id: &str) -> VaultResult<()> {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE contacts SET linked_group_id = NULL, updated_at = ?1 WHERE id = ?2",
        params![now, contact_id],
    )?;
    Ok(())
}

pub fn list_conversations(
    conn: &Connection,
    platform_filter: Option<&str>,
) -> VaultResult<Vec<ConversationSummary>> {
    let sql = if platform_filter.is_some() {
        "SELECT c.id, c.platform, c.title, c.is_group,
                (SELECT COUNT(*) FROM conversation_participants cp WHERE cp.conversation_id = c.id) AS part_cnt,
                (SELECT COUNT(*) FROM messages m WHERE m.conversation_id = c.id) AS msg_cnt,
                (SELECT COUNT(*) FROM attachments a WHERE a.conversation_id = c.id AND a.is_missing = 0) AS media_cnt,
                c.first_message_at, c.last_message_at, c.source_file_id
         FROM conversations c
         WHERE c.platform = ?1
         ORDER BY COALESCE(c.last_message_at, c.created_at) DESC"
    } else {
        "SELECT c.id, c.platform, c.title, c.is_group,
                (SELECT COUNT(*) FROM conversation_participants cp WHERE cp.conversation_id = c.id) AS part_cnt,
                (SELECT COUNT(*) FROM messages m WHERE m.conversation_id = c.id) AS msg_cnt,
                (SELECT COUNT(*) FROM attachments a WHERE a.conversation_id = c.id AND a.is_missing = 0) AS media_cnt,
                c.first_message_at, c.last_message_at, c.source_file_id
         FROM conversations c
         ORDER BY COALESCE(c.last_message_at, c.created_at) DESC"
    };

    let mut stmt = conn.prepare(sql)?;
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ConversationSummary> {
        Ok(ConversationSummary {
            id: r.get(0)?,
            platform: r.get(1)?,
            title: r.get(2)?,
            is_group: r.get::<_, i64>(3)? != 0,
            participant_count: r.get(4)?,
            message_count: r.get(5)?,
            media_count: r.get(6)?,
            first_message_at: r.get(7)?,
            last_message_at: r.get(8)?,
            source_file_id: r.get(9)?,
        })
    };

    let list = if let Some(pf) = platform_filter {
        stmt.query_map(params![pf], map_row)?
            .collect::<Result<Vec<_>, _>>()?
    } else {
        stmt.query_map([], map_row)?
            .collect::<Result<Vec<_>, _>>()?
    };
    Ok(list)
}

pub fn get_conversation_messages(
    conn: &Connection,
    conversation_id: &str,
    limit: i64,
    offset: i64,
) -> VaultResult<Vec<MessageRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, original_message_id, conversation_id, platform, sender_id, sender_display_name,
                original_timestamp_text, normalized_timestamp, timezone_info, message_type,
                text_content, source_file_id, imported_at, provenance_note
         FROM messages
         WHERE conversation_id = ?1
         ORDER BY COALESCE(normalized_timestamp, imported_at) ASC, rowid ASC
         LIMIT ?2 OFFSET ?3",
    )?;
    let mut messages = stmt
        .query_map(params![conversation_id, limit, offset], map_message_row)?
        .collect::<Result<Vec<_>, _>>()?;
    hydrate_messages(conn, &mut messages)?;
    Ok(messages)
}

pub fn get_timeline_messages(
    conn: &Connection,
    platform_filter: Option<&str>,
    contact_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> VaultResult<Vec<MessageRecord>> {
    let mut sql = String::from(
        "SELECT id, original_message_id, conversation_id, platform, sender_id, sender_display_name,
                original_timestamp_text, normalized_timestamp, timezone_info, message_type,
                text_content, source_file_id, imported_at, provenance_note
         FROM messages WHERE 1=1 ",
    );
    let mut bind_vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(pf) = platform_filter {
        if pf != "all" {
            sql.push_str(" AND platform = ? ");
            bind_vals.push(Box::new(pf.to_string()));
        }
    }
    if let Some(cid) = contact_id {
        if !cid.is_empty() {
            sql.push_str(" AND sender_id = ? ");
            bind_vals.push(Box::new(cid.to_string()));
        }
    }
    sql.push_str(" ORDER BY COALESCE(normalized_timestamp, imported_at) DESC, rowid DESC LIMIT ? OFFSET ?");
    bind_vals.push(Box::new(limit));
    bind_vals.push(Box::new(offset));

    let refs: Vec<&dyn rusqlite::ToSql> = bind_vals.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let mut messages = stmt
        .query_map(refs.as_slice(), map_message_row)?
        .collect::<Result<Vec<_>, _>>()?;
    hydrate_messages(conn, &mut messages)?;
    Ok(messages)
}

pub fn search_messages(conn: &Connection, q: &SearchQuery) -> VaultResult<Vec<SearchResultItem>> {
    let mut bind_vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let has_text_query = !q.query.trim().is_empty();

    let mut sql = if has_text_query {
        String::from(
            "SELECT m.id, m.original_message_id, m.conversation_id, m.platform, m.sender_id,
                    m.sender_display_name, m.original_timestamp_text, m.normalized_timestamp,
                    m.timezone_info, m.message_type, m.text_content, m.source_file_id,
                    m.imported_at, m.provenance_note, c.title,
                    snippet(messages_fts, 4, '[', ']', '...', 18) AS snip
             FROM messages_fts f
             JOIN messages m ON m.id = f.message_id
             JOIN conversations c ON c.id = m.conversation_id
             WHERE messages_fts MATCH ? ",
        )
    } else {
        String::from(
            "SELECT m.id, m.original_message_id, m.conversation_id, m.platform, m.sender_id,
                    m.sender_display_name, m.original_timestamp_text, m.normalized_timestamp,
                    m.timezone_info, m.message_type, m.text_content, m.source_file_id,
                    m.imported_at, m.provenance_note, c.title,
                    COALESCE(substr(m.text_content, 1, 160), '') AS snip
             FROM messages m
             JOIN conversations c ON c.id = m.conversation_id
             WHERE 1=1 ",
        )
    };

    if has_text_query {
        // Safely quote user FTS5 terms to prevent FTS syntax errors
        let safe_fts = sanitize_fts5_query(&q.query);
        bind_vals.push(Box::new(safe_fts));
    }
    if q.platform != "all" {
        sql.push_str(" AND m.platform = ? ");
        bind_vals.push(Box::new(q.platform.clone()));
    }
    if let Some(ref cid) = q.contact_id {
        if !cid.is_empty() {
            sql.push_str(" AND m.sender_id = ? ");
            bind_vals.push(Box::new(cid.clone()));
        }
    }
    if let Some(ref df) = q.date_from {
        if !df.is_empty() {
            sql.push_str(" AND m.normalized_timestamp >= ? ");
            bind_vals.push(Box::new(df.clone()));
        }
    }
    if let Some(ref dt) = q.date_to {
        if !dt.is_empty() {
            sql.push_str(" AND m.normalized_timestamp <= ? ");
            bind_vals.push(Box::new(dt.clone()));
        }
    }
    if let Some(ref mtype) = q.message_type {
        if !mtype.is_empty() && mtype != "all" {
            sql.push_str(" AND m.message_type = ? ");
            bind_vals.push(Box::new(mtype.clone()));
        }
    }
    if let Some(has_att) = q.has_attachment {
        if has_att {
            sql.push_str(" AND EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = m.id) ");
        } else {
            sql.push_str(" AND NOT EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = m.id) ");
        }
    }
    if let Some(ref sf) = q.source_file_id {
        if !sf.is_empty() {
            sql.push_str(" AND m.source_file_id = ? ");
            bind_vals.push(Box::new(sf.clone()));
        }
    }

    sql.push_str(" ORDER BY COALESCE(m.normalized_timestamp, m.imported_at) DESC LIMIT ? OFFSET ?");
    bind_vals.push(Box::new(q.limit.clamp(1, 500)));
    bind_vals.push(Box::new(q.offset.max(0)));

    let refs: Vec<&dyn rusqlite::ToSql> = bind_vals.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let mut items = stmt
        .query_map(refs.as_slice(), |r| {
            let msg = map_message_row(r)?;
            let title: String = r.get(14)?;
            let snippet: String = r.get(15)?;
            Ok(SearchResultItem {
                message: msg,
                conversation_title: title,
                snippet,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    for item in &mut items {
        let mut single = vec![item.message.clone()];
        hydrate_messages(conn, &mut single)?;
        item.message = single.remove(0);
    }

    Ok(items)
}

pub fn list_media(
    conn: &Connection,
    platform: Option<&str>,
    media_type: Option<&str>,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> VaultResult<Vec<AttachmentRecord>> {
    let mut sql = String::from(
        "SELECT a.id, a.message_id, a.conversation_id, a.platform, a.media_type,
                a.original_filename, a.mime_type, a.size_bytes, a.sha256,
                a.is_missing, a.missing_reason, a.encrypted_rel_path,
                a.integrity_status, a.created_at, m.sender_display_name
         FROM attachments a
         LEFT JOIN messages m ON m.id = a.message_id
         WHERE 1=1 ",
    );
    let mut bind_vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(pf) = platform {
        if pf != "all" {
            sql.push_str(" AND a.platform = ? ");
            bind_vals.push(Box::new(pf.to_string()));
        }
    }
    if let Some(mt) = media_type {
        if mt != "all" {
            sql.push_str(" AND a.media_type = ? ");
            bind_vals.push(Box::new(mt.to_string()));
        }
    }
    if let Some(q) = search {
        if !q.trim().is_empty() {
            sql.push_str(" AND a.original_filename LIKE ? ");
            bind_vals.push(Box::new(format!("%{}%", q.trim())));
        }
    }
    sql.push_str(" ORDER BY a.created_at DESC LIMIT ? OFFSET ?");
    bind_vals.push(Box::new(limit.clamp(1, 500)));
    bind_vals.push(Box::new(offset.max(0)));

    let refs: Vec<&dyn rusqlite::ToSql> = bind_vals.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let list = stmt
        .query_map(refs.as_slice(), map_attachment_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(list)
}

pub fn list_import_jobs(conn: &Connection) -> VaultResult<Vec<ImportJobRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, platform, source_path, status, started_at, finished_at,
                conversations_imported, messages_imported, messages_skipped_duplicate,
                attachments_imported, attachments_missing, errors_count, original_sha256, summary
         FROM import_jobs ORDER BY started_at DESC LIMIT 100",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ImportJobRecord {
                id: r.get(0)?,
                platform: r.get(1)?,
                source_path: r.get(2)?,
                status: r.get(3)?,
                started_at: r.get(4)?,
                finished_at: r.get(5)?,
                conversations_imported: r.get(6)?,
                messages_imported: r.get(7)?,
                messages_skipped_duplicate: r.get(8)?,
                attachments_imported: r.get(9)?,
                attachments_missing: r.get(10)?,
                errors_count: r.get(11)?,
                original_sha256: r.get(12)?,
                summary: r.get(13)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn list_import_errors(conn: &Connection, job_id: &str) -> VaultResult<Vec<ImportErrorRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, import_job_id, severity, location, message, created_at
         FROM import_errors WHERE import_job_id = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![job_id], |r| {
            Ok(ImportErrorRecord {
                id: r.get(0)?,
                import_job_id: r.get(1)?,
                severity: r.get(2)?,
                location: r.get(3)?,
                message: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn list_scheduled_jobs(conn: &Connection) -> VaultResult<Vec<ScheduledJobRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, job_type, schedule_expr, interval_hours, enabled,
                windows_task_name, registered_in_os, last_run_at, last_status, next_run_at, target_path
         FROM scheduled_jobs ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ScheduledJobRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                job_type: r.get(2)?,
                schedule_expr: r.get(3)?,
                interval_hours: r.get(4)?,
                enabled: r.get::<_, i64>(5)? != 0,
                windows_task_name: r.get(6)?,
                registered_in_os: r.get::<_, i64>(7)? != 0,
                last_run_at: r.get(8)?,
                last_status: r.get(9)?,
                next_run_at: r.get(10)?,
                target_path: r.get(11)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn list_backup_jobs(conn: &Connection) -> VaultResult<Vec<BackupJobRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, backup_type, destination_path, status, size_bytes, file_count,
                manifest_sha256, created_at, verified_at, restore_tested_at, notes
         FROM backup_jobs ORDER BY created_at DESC LIMIT 100",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(BackupJobRecord {
                id: r.get(0)?,
                backup_type: r.get(1)?,
                destination_path: r.get(2)?,
                status: r.get(3)?,
                size_bytes: r.get(4)?,
                file_count: r.get(5)?,
                manifest_sha256: r.get(6)?,
                created_at: r.get(7)?,
                verified_at: r.get(8)?,
                restore_tested_at: r.get(9)?,
                notes: r.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn list_audit_events(conn: &Connection, limit: i64, offset: i64) -> VaultResult<Vec<AuditEventRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, seq_num, event_type, created_at, prev_hash, event_hash, object_id, metadata_json
         FROM audit_events ORDER BY seq_num DESC LIMIT ?1 OFFSET ?2",
    )?;
    let rows = stmt
        .query_map(params![limit.clamp(1, 500), offset.max(0)], |r| {
            Ok(AuditEventRecord {
                id: r.get(0)?,
                seq_num: r.get(1)?,
                event_type: r.get(2)?,
                created_at: r.get(3)?,
                prev_hash: r.get(4)?,
                event_hash: r.get(5)?,
                object_id: r.get(6)?,
                metadata_json: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn map_message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
    Ok(MessageRecord {
        id: r.get(0)?,
        original_message_id: r.get(1)?,
        conversation_id: r.get(2)?,
        platform: r.get(3)?,
        sender_id: r.get(4)?,
        sender_display_name: r.get(5)?,
        original_timestamp_text: r.get(6)?,
        normalized_timestamp: r.get(7)?,
        timezone_info: r.get(8)?,
        message_type: r.get(9)?,
        text_content: r.get(10)?,
        source_file_id: r.get(11)?,
        imported_at: r.get(12)?,
        provenance_note: r.get(13)?,
        attachments: Vec::new(),
        shared_contents: Vec::new(),
    })
}

fn map_attachment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttachmentRecord> {
    Ok(AttachmentRecord {
        id: r.get(0)?,
        message_id: r.get(1)?,
        conversation_id: r.get(2)?,
        platform: r.get(3)?,
        media_type: r.get(4)?,
        original_filename: r.get(5)?,
        mime_type: r.get(6)?,
        size_bytes: r.get(7)?,
        sha256: r.get(8)?,
        is_missing: r.get::<_, i64>(9)? != 0,
        missing_reason: r.get(10)?,
        encrypted_rel_path: r.get(11)?,
        integrity_status: r.get(12)?,
        created_at: r.get(13)?,
        sender_name: r.get(14)?,
    })
}

fn hydrate_messages(conn: &Connection, messages: &mut [MessageRecord]) -> VaultResult<()> {
    let mut att_stmt = conn.prepare(
        "SELECT a.id, a.message_id, a.conversation_id, a.platform, a.media_type,
                a.original_filename, a.mime_type, a.size_bytes, a.sha256,
                a.is_missing, a.missing_reason, a.encrypted_rel_path,
                a.integrity_status, a.created_at, NULL
         FROM attachments a WHERE a.message_id = ?1",
    )?;
    let mut sh_stmt = conn.prepare(
        "SELECT id, message_id, content_type, source_url, title, owner_handle, note
         FROM shared_content WHERE message_id = ?1",
    )?;

    for m in messages.iter_mut() {
        m.attachments = att_stmt
            .query_map(params![m.id], map_attachment_row)?
            .collect::<Result<Vec<_>, _>>()?;
        m.shared_contents = sh_stmt
            .query_map(params![m.id], |r| {
                Ok(SharedContentRecord {
                    id: r.get(0)?,
                    message_id: r.get(1)?,
                    content_type: r.get(2)?,
                    source_url: r.get(3)?,
                    title: r.get(4)?,
                    owner_handle: r.get(5)?,
                    note: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
    }
    Ok(())
}

fn sanitize_fts5_query(raw: &str) -> String {
    let terms: Vec<String> = raw
        .split_whitespace()
        .map(|w| {
            let clean = w.replace('"', "");
            format!("\"{}\"", clean)
        })
        .collect();
    if terms.is_empty() {
        "\"\"".to_string()
    } else {
        terms.join(" AND ")
    }
}
