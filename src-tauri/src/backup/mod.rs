use crate::crypto::{cipher, verify_manifest_signature, ActiveVaultKeys, VaultKeyHeader};
use crate::db;
use crate::error::{TraceVaultError, VaultResult};
use crate::integrity::audit;
use crate::models::{BackupJobRecord, BackupRestoreTestResult};
use crate::storage::{atomic_write, VaultPaths};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifestFileEntry {
    pub rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub backup_id: String,
    pub backup_type: String,
    pub created_at: String,
    pub vault_key_version: u32,
    pub files: Vec<BackupManifestFileEntry>,
    pub root_hash: String,
    pub signature_hex: String,
    pub public_key_hex: String,
}

/// Create a verified encrypted backup (full or incremental) into `dest_root`.
/// Rules:
/// - Never overwrites an existing backup folder; creates a fresh timestamped folder.
/// - Flushes SQLCipher WAL before snapshotting `vault.db.enc`.
/// - Verifies every copied file's SHA-256 BEFORE marking the backup as `verified`.
/// - Never deletes the only copy of source evidence.
pub fn create_encrypted_backup(
    conn: &Connection,
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
    backup_type: &str, // "full" | "incremental"
    destination_root: Option<&Path>,
) -> VaultResult<BackupJobRecord> {
    if backup_type != "full" && backup_type != "incremental" {
        return Err(TraceVaultError::InvalidInput(
            "backup_type must be 'full' or 'incremental'".into(),
        ));
    }

    let base_dir = destination_root
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.encrypted_backups_dir());
    fs::create_dir_all(&base_dir)?;

    let backup_id = format!("bkp-{}", uuid::Uuid::new_v4());
    let created_at = chrono::Utc::now().to_rfc3339();
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let target_dir = base_dir.join(format!("TraceVault_{}_{}", backup_type, stamp));
    if target_dir.exists() {
        return Err(TraceVaultError::Backup(
            "Backup target directory already exists; refusing to overwrite.".into(),
        ));
    }

    conn.execute(
        "INSERT INTO backup_jobs (id, backup_type, destination_path, status, created_at)
         VALUES (?1, ?2, ?3, 'in_progress', ?4)",
        params![
            backup_id,
            backup_type,
            target_dir.display().to_string(),
            created_at
        ],
    )?;

    // Checkpoint WAL so vault.db.enc contains all committed encrypted pages
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    // For incremental backup, load hashes from latest verified backup to skip unchanged blobs
    let prev_hashes = if backup_type == "incremental" {
        load_latest_verified_backup_hashes(conn).unwrap_or_default()
    } else {
        HashMap::new()
    };

    fs::create_dir_all(&target_dir)?;

    let vault_dir = paths.vault_dir();
    let mut entries = Vec::new();
    let mut total_bytes: u64 = 0;

    for entry in WalkDir::new(&vault_dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let abs = entry.path();
        let rel = abs
            .strip_prefix(&vault_dir)
            .map_err(|_| TraceVaultError::Backup("Failed to compute relative vault path".into()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");

        // Skip transient SQLite WAL/SHM journal files
        if rel_str.ends_with("-wal") || rel_str.ends_with("-shm") || rel_str.ends_with(".tmp") {
            continue;
        }

        let (src_sha, src_size) = cipher::sha256_file(abs)?;

        // Always include key_header.json and vault.db.enc even in incremental backups for standalone recoverability
        let always_include = rel_str == "key_header.json" || rel_str == "vault.db.enc";
        if !always_include && prev_hashes.get(&rel_str).map(|h| h == &src_sha).unwrap_or(false) {
            continue;
        }

        let dst_file = target_dir.join(rel);
        if let Some(parent) = dst_file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(abs, &dst_file)?;

        // Immediately verify copied file integrity (SHA-256)
        let (dst_sha, dst_size) = cipher::sha256_file(&dst_file)?;
        if dst_sha != src_sha || dst_size != src_size {
            let _ = fs::remove_dir_all(&target_dir);
            let _ = conn.execute(
                "UPDATE backup_jobs SET status = 'failed', notes = 'Post-copy SHA-256 verification failed' WHERE id = ?1",
                params![backup_id],
            );
            return Err(TraceVaultError::Backup(format!(
                "Backup verification mismatch on {}",
                rel_str
            )));
        }

        total_bytes = total_bytes.saturating_add(dst_size);
        entries.push(BackupManifestFileEntry {
            rel_path: rel_str,
            sha256: dst_sha,
            size_bytes: dst_size,
        });
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let payload_val = json!({
        "backup_id": backup_id,
        "backup_type": backup_type,
        "created_at": created_at,
        "vault_key_version": keys.key_version,
        "files": entries,
    });
    let canonical = audit::canonical_json_string(&payload_val);
    let root_hash = cipher::sha256_bytes(canonical.as_bytes());
    let signature_hex = keys.sign_manifest(canonical.as_bytes());
    let public_key_hex = hex::encode(keys.verifying_key.to_bytes());

    let manifest = BackupManifest {
        backup_id: backup_id.clone(),
        backup_type: backup_type.to_string(),
        created_at: created_at.clone(),
        vault_key_version: keys.key_version,
        files: entries.clone(),
        root_hash: root_hash.clone(),
        signature_hex,
        public_key_hex,
    };

    let manifest_path = target_dir.join("backup_manifest.json");
    atomic_write(&manifest_path, serde_json::to_string_pretty(&manifest)?.as_bytes())?;

    let verified_at = chrono::Utc::now().to_rfc3339();
    let notes = format!(
        "Verified {} encrypted file(s), SHA-256 & Ed25519 manifest signed.",
        entries.len()
    );

    conn.execute(
        "UPDATE backup_jobs
         SET status = 'verified', size_bytes = ?1, file_count = ?2,
             manifest_sha256 = ?3, verified_at = ?4, notes = ?5
         WHERE id = ?6",
        params![
            total_bytes as i64,
            entries.len() as i64,
            root_hash,
            verified_at,
            notes,
            backup_id
        ],
    )?;

    audit::record_audit_event(
        conn,
        keys,
        "BACKUP_CREATED_AND_VERIFIED",
        Some(&backup_id),
        json!({
            "backup_type": backup_type,
            "file_count": entries.len(),
            "size_bytes": total_bytes,
            "manifest_sha256": root_hash
        }),
    )?;

    Ok(BackupJobRecord {
        id: backup_id,
        backup_type: backup_type.to_string(),
        destination_path: target_dir.display().to_string(),
        status: "verified".into(),
        size_bytes: total_bytes as i64,
        file_count: entries.len() as i64,
        manifest_sha256: Some(root_hash),
        created_at,
        verified_at: Some(verified_at),
        restore_tested_at: None,
        notes: Some(notes),
    })
}

/// Perform a full non-destructive restore test of an encrypted backup:
/// 1. Parses `backup_manifest.json` and verifies Ed25519 signature + root hash.
/// 2. Recomputes SHA-256 of every backed-up file.
/// 3. Copies `vault.db.enc` to a temporary directory and decrypts it with SQLCipher using active keys.
pub fn test_backup_restore(
    conn: &Connection,
    header: &VaultKeyHeader,
    keys: &ActiveVaultKeys,
    backup_id: &str,
) -> VaultResult<BackupRestoreTestResult> {
    let dest_str: String = conn
        .query_row(
            "SELECT destination_path FROM backup_jobs WHERE id = ?1",
            params![backup_id],
            |r| r.get(0),
        )
        .map_err(|_| TraceVaultError::NotFound(format!("Backup {} not found", backup_id)))?;

    let backup_dir = PathBuf::from(&dest_str);
    let manifest_path = backup_dir.join("backup_manifest.json");
    if !manifest_path.exists() {
        return Err(TraceVaultError::Backup(
            "backup_manifest.json missing from backup directory".into(),
        ));
    }

    let manifest_str = fs::read_to_string(&manifest_path)?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_str)?;

    let payload_val = json!({
        "backup_id": manifest.backup_id,
        "backup_type": manifest.backup_type,
        "created_at": manifest.created_at,
        "vault_key_version": manifest.vault_key_version,
        "files": manifest.files,
    });
    let canonical = audit::canonical_json_string(&payload_val);
    let hash_ok = cipher::sha256_bytes(canonical.as_bytes()) == manifest.root_hash;
    let sig_ok = verify_manifest_signature(
        &header.manifest_public_key_hex,
        canonical.as_bytes(),
        &manifest.signature_hex,
    )
    .unwrap_or(false);
    let manifest_signature_ok = hash_ok && sig_ok;

    let mut files_verified = 0i64;
    let mut file_errors = Vec::new();
    for f in &manifest.files {
        let p = backup_dir.join(&f.rel_path);
        if !p.exists() {
            file_errors.push(format!("Missing: {}", f.rel_path));
            continue;
        }
        match cipher::sha256_file(&p) {
            Ok((sha, sz)) if sha == f.sha256 && sz == f.size_bytes => {
                files_verified += 1;
            }
            _ => file_errors.push(format!("Hash mismatch: {}", f.rel_path)),
        }
    }

    // Test SQLCipher decryption of backed-up vault.db.enc in an ephemeral temp path
    let db_decryption_ok = {
        let bkp_db = backup_dir.join("vault.db.enc");
        if bkp_db.exists() {
            let tmp = std::env::temp_dir().join(format!("tv_restore_test_{}.db", uuid::Uuid::new_v4()));
            let ok = if fs::copy(&bkp_db, &tmp).is_ok() {
                let res = db::open_encrypted_db(&tmp, keys)
                    .and_then(|test_conn| {
                        let _: i64 = test_conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
                        Ok(())
                    })
                    .is_ok();
                let _ = fs::remove_file(&tmp);
                let _ = fs::remove_file(format!("{}-wal", tmp.display()));
                let _ = fs::remove_file(format!("{}-shm", tmp.display()));
                res
            } else {
                false
            };
            ok
        } else {
            false
        }
    };

    let passed = manifest_signature_ok && file_errors.is_empty() && db_decryption_ok;
    let tested_at = chrono::Utc::now().to_rfc3339();
    let details = if passed {
        format!(
            "Restore test PASSED: {}/{} files verified, Ed25519 manifest valid, SQLCipher DB decrypted cleanly.",
            files_verified,
            manifest.files.len()
        )
    } else {
        format!(
            "Restore test FAILED: sig_ok={}, db_ok={}, file_errors={:?}",
            manifest_signature_ok, db_decryption_ok, file_errors
        )
    };

    if passed {
        let _ = conn.execute(
            "UPDATE backup_jobs SET restore_tested_at = ?1 WHERE id = ?2",
            params![tested_at, backup_id],
        );
    }

    audit::record_audit_event(
        conn,
        keys,
        "BACKUP_RESTORE_TEST",
        Some(backup_id),
        json!({
            "passed": passed,
            "files_verified": files_verified,
            "db_decryption_ok": db_decryption_ok,
            "manifest_signature_ok": manifest_signature_ok
        }),
    )?;

    Ok(BackupRestoreTestResult {
        backup_id: backup_id.to_string(),
        passed,
        files_verified,
        db_decryption_ok,
        manifest_signature_ok,
        tested_at,
        details,
    })
}

fn load_latest_verified_backup_hashes(conn: &Connection) -> VaultResult<HashMap<String, String>> {
    let dest: Option<String> = conn
        .query_row(
            "SELECT destination_path FROM backup_jobs WHERE status = 'verified' ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .ok();
    let mut map = HashMap::new();
    if let Some(d) = dest {
        let mp = Path::new(&d).join("backup_manifest.json");
        if let Ok(raw) = fs::read_to_string(mp) {
            if let Ok(m) = serde_json::from_str::<BackupManifest>(&raw) {
                for f in m.files {
                    map.insert(f.rel_path, f.sha256);
                }
            }
        }
    }
    Ok(map)
}
