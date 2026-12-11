pub mod audit;

use crate::crypto::{cipher, verify_manifest_signature, ActiveVaultKeys, VaultKeyHeader};
use crate::db::queries;
use crate::error::VaultResult;
use crate::models::{IntegrityIssue, IntegrityVerificationReport};
use crate::storage::{atomic_write, VaultPaths};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const INTEGRITY_DISCLAIMER: &str = "Cryptographic SHA-256 hashes and Ed25519 manifest signatures verify internal consistency with the archived copy preserved inside TraceVault. They do not independently authenticate the real-world origin or accuracy of the external platform conversation.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestItemPayload {
    pub item_type: String,
    pub object_id: String,
    pub platform: String,
    pub rel_path: String,
    pub expected_sha256: String,
    pub size_bytes: i64,
}

/// Generate a canonical, Ed25519-signed integrity manifest covering all preserved originals and attachments.
pub fn generate_signed_manifest(
    conn: &Connection,
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
) -> VaultResult<String> {
    let mut items: Vec<ManifestItemPayload> = Vec::new();

    {
        let mut stmt = conn.prepare(
            "SELECT id, platform, encrypted_rel_path, sha256, size_bytes
             FROM source_files ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ManifestItemPayload {
                item_type: "original_export".into(),
                object_id: r.get(0)?,
                platform: r.get(1)?,
                rel_path: r.get(2)?,
                expected_sha256: r.get(3)?,
                size_bytes: r.get(4)?,
            })
        })?;
        for r in rows {
            items.push(r?);
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT id, platform, encrypted_rel_path, sha256, size_bytes
             FROM attachments
             WHERE is_missing = 0 AND encrypted_rel_path IS NOT NULL AND sha256 IS NOT NULL
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ManifestItemPayload {
                item_type: "media_attachment".into(),
                object_id: r.get(0)?,
                platform: r.get(1)?,
                rel_path: r.get(2)?,
                expected_sha256: r.get(3)?,
                size_bytes: r.get(4)?,
            })
        })?;
        for r in rows {
            items.push(r?);
        }
    }

    let manifest_id = format!("man-{}", uuid::Uuid::new_v4());
    let created_at = chrono::Utc::now().to_rfc3339();
    let payload_val = json!({
        "manifest_id": manifest_id,
        "created_at": created_at,
        "item_count": items.len(),
        "items": items,
    });
    let canonical = audit::canonical_json_string(&payload_val);
    let root_hash = cipher::sha256_bytes(canonical.as_bytes());
    let signature_hex = keys.sign_manifest(canonical.as_bytes());
    let public_key_hex = hex::encode(keys.verifying_key.to_bytes());

    conn.execute(
        "INSERT INTO integrity_manifests (id, created_at, root_hash, signature_hex, public_key_hex, item_count, canonical_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            manifest_id,
            created_at,
            root_hash,
            signature_hex,
            public_key_hex,
            items.len() as i64,
            canonical
        ],
    )?;

    for item in &items {
        let item_id = format!("mi-{}", uuid::Uuid::new_v4());
        conn.execute(
            "INSERT INTO integrity_items (id, manifest_id, item_type, object_id, rel_path, expected_sha256, size_bytes, verified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                item_id,
                manifest_id,
                item.item_type,
                item.object_id,
                item.rel_path,
                item.expected_sha256,
                item.size_bytes,
                created_at
            ],
        )?;
    }

    // Also persist signed manifest envelope to Vault/Manifests/
    let envelope = json!({
        "manifest_id": manifest_id,
        "created_at": created_at,
        "root_hash": root_hash,
        "signature_hex": signature_hex,
        "public_key_hex": public_key_hex,
        "canonical_payload": canonical,
    });
    let manifest_file = paths
        .manifests_dir()
        .join(format!("{}.json", manifest_id));
    atomic_write(&manifest_file, serde_json::to_string_pretty(&envelope)?.as_bytes())?;

    audit::record_audit_event(
        conn,
        keys,
        "MANIFEST_GENERATED",
        Some(&manifest_id),
        json!({ "item_count": items.len(), "root_hash": root_hash }),
    )?;

    Ok(manifest_id)
}

/// Run a complete cryptographic integrity verification across:
/// - Latest signed manifest (Ed25519 signature + root hash)
/// - Every archived original export (stream-decrypt & verify plaintext SHA-256)
/// - Every archived media attachment (stream-decrypt & verify plaintext SHA-256)
/// - Full hash-chained audit log
/// - Missing attachments & incomplete imports
pub fn verify_vault_integrity(
    conn: &Connection,
    paths: &VaultPaths,
    header: &VaultKeyHeader,
    keys: &ActiveVaultKeys,
) -> VaultResult<IntegrityVerificationReport> {
    let verified_at = chrono::Utc::now().to_rfc3339();

    let latest_manifest: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT id, root_hash, signature_hex, canonical_json
             FROM integrity_manifests ORDER BY created_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    let (manifest_id, manifest_signature_valid) = match latest_manifest {
        Some((mid, root_hash, sig_hex, canonical)) => {
            let hash_ok = cipher::sha256_bytes(canonical.as_bytes()) == root_hash;
            let sig_ok = verify_manifest_signature(
                &header.manifest_public_key_hex,
                canonical.as_bytes(),
                &sig_hex,
            )
            .unwrap_or(false);
            (mid, hash_ok && sig_ok)
        }
        None => {
            let mid = generate_signed_manifest(conn, paths, keys)?;
            (mid, true)
        }
    };

    let mut total_checked = 0i64;
    let mut valid_items = 0i64;
    let mut missing_files = Vec::new();
    let mut modified_files = Vec::new();

    // 1. Verify all original exports
    {
        let mut stmt = conn.prepare(
            "SELECT id, platform, original_filename, encrypted_rel_path, sha256 FROM source_files",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        for (id, platform, fname, rel_path, expected_sha) in rows {
            total_checked += 1;
            let full_path = paths.resolve_vault_rel(&rel_path)?;
            if !full_path.exists() {
                missing_files.push(IntegrityIssue {
                    item_type: "original_export".into(),
                    object_id: id,
                    label: fname,
                    expected_sha256: Some(expected_sha),
                    actual_sha256: None,
                    reason: format!("Encrypted original file missing at {}", rel_path),
                });
                continue;
            }
            let aad = format!("original:{}:{}", platform, id);
            let mut sink = std::io::sink();
            match cipher::decrypt_file_to_writer(&keys.originals_key, &full_path, &mut sink, aad.as_bytes()) {
                Ok(actual_sha) if actual_sha == expected_sha => {
                    valid_items += 1;
                }
                Ok(actual_sha) => {
                    modified_files.push(IntegrityIssue {
                        item_type: "original_export".into(),
                        object_id: id,
                        label: fname,
                        expected_sha256: Some(expected_sha),
                        actual_sha256: Some(actual_sha),
                        reason: "Plaintext SHA-256 mismatch".into(),
                    });
                }
                Err(e) => {
                    modified_files.push(IntegrityIssue {
                        item_type: "original_export".into(),
                        object_id: id,
                        label: fname,
                        expected_sha256: Some(expected_sha),
                        actual_sha256: None,
                        reason: format!("Authenticated decryption failed (tampered/corrupt): {}", e),
                    });
                }
            }
        }
    }

    // 2. Verify all non-missing media attachments
    {
        let mut stmt = conn.prepare(
            "SELECT id, platform, original_filename, encrypted_rel_path, sha256
             FROM attachments WHERE is_missing = 0",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        for (id, platform, fname, rel_opt, expected_opt) in rows {
            total_checked += 1;
            let (rel_path, expected_sha) = match (rel_opt, expected_opt) {
                (Some(r), Some(s)) => (r, s),
                _ => {
                    missing_files.push(IntegrityIssue {
                        item_type: "media_attachment".into(),
                        object_id: id.clone(),
                        label: fname,
                        expected_sha256: None,
                        actual_sha256: None,
                        reason: "Attachment record missing storage reference or hash".into(),
                    });
                    let _ = conn.execute(
                        "UPDATE attachments SET integrity_status = 'missing' WHERE id = ?1",
                        params![id],
                    );
                    continue;
                }
            };

            let full_path = paths.resolve_vault_rel(&rel_path)?;
            if !full_path.exists() {
                missing_files.push(IntegrityIssue {
                    item_type: "media_attachment".into(),
                    object_id: id.clone(),
                    label: fname,
                    expected_sha256: Some(expected_sha),
                    actual_sha256: None,
                    reason: format!("Encrypted media file missing at {}", rel_path),
                });
                let _ = conn.execute(
                    "UPDATE attachments SET integrity_status = 'missing' WHERE id = ?1",
                    params![id],
                );
                continue;
            }

            let aad = format!("media:{}:{}", platform, id);
            let mut sink = std::io::sink();
            match cipher::decrypt_file_to_writer(&keys.media_key, &full_path, &mut sink, aad.as_bytes()) {
                Ok(actual_sha) if actual_sha == expected_sha => {
                    valid_items += 1;
                    let _ = conn.execute(
                        "UPDATE attachments SET integrity_status = 'verified' WHERE id = ?1",
                        params![id],
                    );
                }
                Ok(actual_sha) => {
                    modified_files.push(IntegrityIssue {
                        item_type: "media_attachment".into(),
                        object_id: id.clone(),
                        label: fname,
                        expected_sha256: Some(expected_sha),
                        actual_sha256: Some(actual_sha),
                        reason: "Media SHA-256 mismatch".into(),
                    });
                    let _ = conn.execute(
                        "UPDATE attachments SET integrity_status = 'mismatch' WHERE id = ?1",
                        params![id],
                    );
                }
                Err(e) => {
                    modified_files.push(IntegrityIssue {
                        item_type: "media_attachment".into(),
                        object_id: id.clone(),
                        label: fname,
                        expected_sha256: Some(expected_sha),
                        actual_sha256: None,
                        reason: format!("Authenticated decryption failed: {}", e),
                    });
                    let _ = conn.execute(
                        "UPDATE attachments SET integrity_status = 'mismatch' WHERE id = ?1",
                        params![id],
                    );
                }
            }
        }
    }

    // 3. Verify hash-chained audit log
    let (audit_chain_valid, audit_events_checked) = audit::verify_audit_chain(conn, keys)?;

    // 4. Count missing attachments & incomplete imports
    let missing_attachments_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM attachments WHERE is_missing = 1",
        [],
        |r| r.get(0),
    )?;
    let incomplete_imports_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM import_jobs WHERE status IN ('running', 'failed')",
        [],
        |r| r.get(0),
    )?;

    let overall_status = if manifest_signature_valid
        && audit_chain_valid
        && missing_files.is_empty()
        && modified_files.is_empty()
    {
        "passed".to_string()
    } else {
        "issues_detected".to_string()
    };

    queries::set_setting(conn, "last_integrity_check_at", &verified_at)?;
    queries::set_setting(conn, "last_integrity_status", &overall_status)?;

    audit::record_audit_event(
        conn,
        keys,
        "INTEGRITY_VERIFICATION",
        Some(&manifest_id),
        json!({
            "overall_status": overall_status,
            "total_checked": total_checked,
            "valid_items": valid_items,
            "missing_files": missing_files.len(),
            "modified_files": modified_files.len(),
            "manifest_signature_valid": manifest_signature_valid,
            "audit_chain_valid": audit_chain_valid
        }),
    )?;

    Ok(IntegrityVerificationReport {
        manifest_id,
        verified_at,
        overall_status,
        total_items_checked: total_checked,
        valid_items,
        missing_files,
        modified_files,
        manifest_signature_valid,
        audit_chain_valid,
        audit_events_checked,
        missing_attachments_count,
        incomplete_imports_count,
        disclaimer: INTEGRITY_DISCLAIMER.into(),
    })
}
