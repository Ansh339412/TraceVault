pub mod queries;
pub mod schema;

use crate::crypto::ActiveVaultKeys;
use crate::error::{TraceVaultError, VaultResult};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

/// Open or initialize the SQLCipher-encrypted database at `db_path`.
/// Enforces:
/// - Raw 256-bit HKDF-derived key (`PRAGMA key = "x'...'";`)
/// - SQLCipher 4 compatibility
/// - Foreign keys ON
/// - WAL mode for transactional atomicity
/// - Secure delete ON (overwrites deleted data inside encrypted pages)
pub fn open_encrypted_db(db_path: &Path, keys: &ActiveVaultKeys) -> VaultResult<Connection> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )?;

    let pragma_key = keys.sqlcipher_pragma_key();
    conn.pragma_update(None, "key", pragma_key.as_str())?;
    conn.pragma_update(None, "cipher_compatibility", 4)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;

    // Verify the database can actually be decrypted with this key
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_row| Ok(()))
        .map_err(|_| {
            TraceVaultError::Database(
                "Failed to decrypt vault database. Key mismatch or database corruption.".into(),
            )
        })?;

    Ok(conn)
}

/// Initialize the full TraceVault schema, default settings, and default scheduled job definitions.
pub fn initialize_schema(conn: &Connection) -> VaultResult<()> {
    conn.execute_batch(schema::SCHEMA_SQL)?;

    let now = chrono::Utc::now().to_rfc3339();
    let defaults = [
        ("auto_lock_minutes", "15"),
        ("backup_retention_count", "10"),
        ("timezone_display", "UTC"),
        ("schema_version", "1"),
    ];
    for (k, v) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO vault_settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![k, v, now],
        )?;
    }

    // Seed default scheduled job entries (not automatically registered in OS until user enables/syncs)
    let default_jobs = [
        (
            "job-inbox-import",
            "Import Inbox Check",
            "inbox_import",
            "Every 6 hours",
            6i64,
            "TraceVault_InboxImport",
        ),
        (
            "job-backup-verify",
            "Daily Backup Verification",
            "backup_verify",
            "Daily (24 hours)",
            24i64,
            "TraceVault_BackupVerify",
        ),
        (
            "job-integrity-full",
            "Weekly Full Integrity Verification",
            "integrity_full",
            "Weekly (168 hours)",
            168i64,
            "TraceVault_IntegrityFull",
        ),
        (
            "job-external-backup",
            "External Drive Encrypted Backup",
            "external_backup",
            "When configured drive is available (Daily check)",
            24i64,
            "TraceVault_ExternalBackup",
        ),
    ];

    for (id, name, jtype, expr, hours, task_name) in default_jobs {
        conn.execute(
            "INSERT OR IGNORE INTO scheduled_jobs
             (id, name, job_type, schedule_expr, interval_hours, enabled, windows_task_name, registered_in_os)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, 0)",
            rusqlite::params![id, name, jtype, expr, hours, task_name],
        )?;
    }

    Ok(())
}
