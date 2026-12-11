use crate::crypto::ActiveVaultKeys;
use crate::error::VaultResult;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Append a cryptographically hash-chained audit event to `audit_events`.
/// SECURITY: `metadata` must NEVER contain passwords, recovery keys, encryption keys, or message plaintext.
pub fn record_audit_event(
    conn: &Connection,
    keys: &ActiveVaultKeys,
    event_type: &str,
    object_id: Option<&str>,
    metadata: Value,
) -> VaultResult<String> {
    let prev: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq_num, event_hash FROM audit_events ORDER BY seq_num DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let (seq_num, prev_hash) = match prev {
        Some((s, h)) => (s + 1, h),
        None => (1, GENESIS_HASH.to_string()),
    };

    let id = format!("aud-{}", uuid::Uuid::new_v4());
    let created_at = chrono::Utc::now().to_rfc3339();
    let canonical_meta = canonical_json_string(&metadata);

    let event_hash = compute_event_hash(
        &keys.audit_key,
        &id,
        seq_num,
        event_type,
        &created_at,
        &prev_hash,
        object_id,
        &canonical_meta,
    );

    conn.execute(
        "INSERT INTO audit_events (id, seq_num, event_type, created_at, prev_hash, event_hash, object_id, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            seq_num,
            event_type,
            created_at,
            prev_hash,
            event_hash,
            object_id,
            canonical_meta
        ],
    )?;

    Ok(id)
}

/// Verify the entire audit event chain from sequence #1 to the latest event.
/// Returns `(is_valid, total_events_checked)`.
pub fn verify_audit_chain(conn: &Connection, keys: &ActiveVaultKeys) -> VaultResult<(bool, i64)> {
    let mut stmt = conn.prepare(
        "SELECT id, seq_num, event_type, created_at, prev_hash, event_hash, object_id, metadata_json
         FROM audit_events ORDER BY seq_num ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;

    let mut expected_seq = 1i64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0i64;

    for row in rows {
        let (id, seq, etype, created_at, prev_hash, stored_hash, obj_id, meta_json) = row?;
        count += 1;

        if seq != expected_seq || prev_hash != expected_prev {
            return Ok((false, count));
        }

        let recomputed = compute_event_hash(
            &keys.audit_key,
            &id,
            seq,
            &etype,
            &created_at,
            &prev_hash,
            obj_id.as_deref(),
            &meta_json,
        );

        if recomputed != stored_hash {
            return Ok((false, count));
        }

        expected_seq += 1;
        expected_prev = stored_hash;
    }

    Ok((true, count))
}

#[allow(clippy::too_many_arguments)]
fn compute_event_hash(
    audit_key: &[u8; 32],
    id: &str,
    seq_num: i64,
    event_type: &str,
    created_at: &str,
    prev_hash: &str,
    object_id: Option<&str>,
    canonical_meta: &str,
) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(audit_key).expect("HMAC key size valid");
    mac.update(b"tracevault-audit-v1|");
    mac.update(id.as_bytes());
    mac.update(b"|");
    mac.update(&seq_num.to_le_bytes());
    mac.update(b"|");
    mac.update(event_type.as_bytes());
    mac.update(b"|");
    mac.update(created_at.as_bytes());
    mac.update(b"|");
    mac.update(prev_hash.as_bytes());
    mac.update(b"|");
    mac.update(object_id.unwrap_or("").as_bytes());
    mac.update(b"|");
    mac.update(canonical_meta.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Produce deterministic canonical JSON (sorted object keys recursively) before hashing or signing.
pub fn canonical_json_string(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json_string(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", parts.join(","))
        }
        _ => serde_json::to_string(val).unwrap_or_else(|_| "null".into()),
    }
}
