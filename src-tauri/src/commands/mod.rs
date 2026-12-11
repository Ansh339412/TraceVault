use crate::backup;
use crate::crypto::{self, cipher, dpapi, ActiveVaultKeys, VaultKeyHeader};
use crate::db::{self, queries};
use crate::error::{TraceVaultError, VaultResult};
use crate::import;
use crate::integrity::{self, audit};
use crate::models::{
    AttachmentRecord, AuditEventRecord, BackupJobRecord, BackupRestoreTestResult, ContactRecord,
    ConversationSummary, DashboardStats, EvidenceReportResult, ImportErrorRecord, ImportJobRecord,
    IntegrityVerificationReport, MessageRecord, ScheduledJobRecord, SearchQuery, SearchResultItem,
    VaultInitResult, VaultStatus,
};
use crate::report;
use crate::scheduler;
use crate::storage::{atomic_write, VaultPaths};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use rusqlite::Connection;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::State;

pub struct UnlockedSession {
    pub keys: ActiveVaultKeys,
    pub header: VaultKeyHeader,
    pub conn: Connection,
}

pub struct AppStateInner {
    pub paths: VaultPaths,
    pub session: Option<UnlockedSession>,
    pub failed_attempts: u32,
    pub lockout_until_epoch: Option<i64>,
    pub auto_lock_minutes: u32,
}

pub struct AppState(pub Mutex<AppStateInner>);

impl AppState {
    pub fn new(root: PathBuf) -> Self {
        let paths = VaultPaths::new(root);
        let _ = paths.ensure_structure();
        Self(Mutex::new(AppStateInner {
            paths,
            session: None,
            failed_attempts: 0,
            lockout_until_epoch: None,
            auto_lock_minutes: 15,
        }))
    }

    pub fn lock_and_zeroize(&self) {
        if let Ok(mut guard) = self.0.lock() {
            if let Some(sess) = guard.session.take() {
                let _ = audit::record_audit_event(
                    &sess.conn,
                    &sess.keys,
                    "VAULT_LOCKED",
                    None,
                    json!({ "reason": "user_or_shutdown" }),
                );
                // Dropping `sess` closes SQLCipher DB and zeroizes ActiveVaultKeys
            }
        }
    }
}

fn load_header(paths: &VaultPaths) -> VaultResult<VaultKeyHeader> {
    let raw = std::fs::read_to_string(paths.key_header_path())
        .map_err(|_| TraceVaultError::VaultNotInitialized)?;
    Ok(serde_json::from_str(&raw)?)
}

fn save_header(paths: &VaultPaths, header: &VaultKeyHeader) -> VaultResult<()> {
    let bytes = serde_json::to_string_pretty(header)?;
    atomic_write(&paths.key_header_path(), bytes.as_bytes())
}

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatus, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let initialized = guard.paths.is_initialized();
    let (dpapi_enabled, key_version) = if let Some(ref s) = guard.session {
        (s.header.dpapi_wrapped_vmk_b64.is_some(), s.header.key_version)
    } else if initialized {
        match load_header(&guard.paths) {
            Ok(h) => (h.dpapi_wrapped_vmk_b64.is_some(), h.key_version),
            Err(_) => (false, 0),
        }
    } else {
        (false, 0)
    };

    Ok(VaultStatus {
        initialized,
        unlocked: guard.session.is_some(),
        vault_root: guard.paths.root.display().to_string(),
        auto_lock_minutes: guard.auto_lock_minutes,
        failed_attempts: guard.failed_attempts,
        lockout_until_epoch: guard.lockout_until_epoch,
        dpapi_enabled,
        key_version,
    })
}

#[tauri::command]
pub fn initialize_vault(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<VaultInitResult, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    if guard.paths.is_initialized() {
        return Err(TraceVaultError::VaultAlreadyInitialized.into());
    }
    guard.paths.ensure_structure().map_err(String::from)?;

    let (header, active_keys, recovery_key) =
        crypto::initialize_vault_keys(&master_password).map_err(String::from)?;
    save_header(&guard.paths, &header).map_err(String::from)?;

    let conn = db::open_encrypted_db(&guard.paths.db_path(), &active_keys).map_err(String::from)?;
    db::initialize_schema(&conn).map_err(String::from)?;

    audit::record_audit_event(
        &conn,
        &active_keys,
        "VAULT_INITIALIZED",
        None,
        json!({ "key_version": header.key_version, "kdf": header.kdf_algorithm }),
    )
    .map_err(String::from)?;

    let created_at = header.created_at.clone();
    let key_version = header.key_version;
    let vault_root = guard.paths.root.display().to_string();

    guard.session = Some(UnlockedSession {
        keys: active_keys,
        header,
        conn,
    });
    guard.failed_attempts = 0;
    guard.lockout_until_epoch = None;

    Ok(VaultInitResult {
        recovery_key,
        vault_root,
        key_version,
        created_at,
    })
}

#[tauri::command]
pub fn unlock_vault(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<VaultStatus, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    if !guard.paths.is_initialized() {
        return Err(TraceVaultError::VaultNotInitialized.into());
    }

    let now_epoch = chrono::Utc::now().timestamp();
    if let Some(until) = guard.lockout_until_epoch {
        if now_epoch < until {
            return Err(TraceVaultError::AuthLockedOut(until).into());
        } else {
            guard.lockout_until_epoch = None;
        }
    }

    let header = load_header(&guard.paths).map_err(String::from)?;
    match crypto::unlock_with_password(&header, &master_password) {
        Ok(keys) => {
            let conn = db::open_encrypted_db(&guard.paths.db_path(), &keys).map_err(String::from)?;
            if let Ok(Some(mins)) = queries::get_setting(&conn, "auto_lock_minutes") {
                if let Ok(parsed) = mins.parse::<u32>() {
                    guard.auto_lock_minutes = parsed;
                }
            }
            let _ = audit::record_audit_event(
                &conn,
                &keys,
                "VAULT_UNLOCKED",
                None,
                json!({ "method": "master_password" }),
            );
            guard.failed_attempts = 0;
            guard.lockout_until_epoch = None;
            let dpapi_enabled = header.dpapi_wrapped_vmk_b64.is_some();
            let key_version = header.key_version;
            guard.session = Some(UnlockedSession { keys, header, conn });

            Ok(VaultStatus {
                initialized: true,
                unlocked: true,
                vault_root: guard.paths.root.display().to_string(),
                auto_lock_minutes: guard.auto_lock_minutes,
                failed_attempts: 0,
                lockout_until_epoch: None,
                dpapi_enabled,
                key_version,
            })
        }
        Err(_) => {
            guard.failed_attempts += 1;
            if guard.failed_attempts >= 5 {
                // Exponential backoff lockout: 30s, 60s, 120s...
                let shift = (guard.failed_attempts - 5).min(5);
                let lockout_secs = 30i64 * (1i64 << shift);
                guard.lockout_until_epoch = Some(now_epoch + lockout_secs);
            }
            Err(TraceVaultError::AuthenticationFailed.into())
        }
    }
}

#[tauri::command]
pub fn recover_vault(
    state: State<'_, AppState>,
    recovery_key: String,
    new_master_password: String,
) -> Result<VaultStatus, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    if !guard.paths.is_initialized() {
        return Err(TraceVaultError::VaultNotInitialized.into());
    }
    let header = load_header(&guard.paths).map_err(String::from)?;
    let (updated_header, keys) =
        crypto::recover_with_recovery_key(&header, &recovery_key, &new_master_password)
            .map_err(String::from)?;
    save_header(&guard.paths, &updated_header).map_err(String::from)?;

    let conn = db::open_encrypted_db(&guard.paths.db_path(), &keys).map_err(String::from)?;
    let _ = audit::record_audit_event(
        &conn,
        &keys,
        "VAULT_RECOVERED",
        None,
        json!({ "new_key_version": updated_header.key_version }),
    );

    let dpapi_enabled = updated_header.dpapi_wrapped_vmk_b64.is_some();
    let key_version = updated_header.key_version;
    guard.failed_attempts = 0;
    guard.lockout_until_epoch = None;
    guard.session = Some(UnlockedSession {
        keys,
        header: updated_header,
        conn,
    });

    Ok(VaultStatus {
        initialized: true,
        unlocked: true,
        vault_root: guard.paths.root.display().to_string(),
        auto_lock_minutes: guard.auto_lock_minutes,
        failed_attempts: 0,
        lockout_until_epoch: None,
        dpapi_enabled,
        key_version,
    })
}

#[tauri::command]
pub fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    state.lock_and_zeroize();
    Ok(())
}

#[tauri::command]
pub fn rotate_vault_credentials(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
    rotate_recovery_key: bool,
) -> Result<Option<String>, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let paths = guard.paths.clone();
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;

    // Verify current password before permitting key rotation
    crypto::unlock_with_password(&sess.header, &current_password)
        .map_err(|_| TraceVaultError::AuthenticationFailed.to_string())?;

    let (updated_header, new_recovery) =
        crypto::rotate_credentials(&sess.header, &sess.keys, &new_password, rotate_recovery_key)
            .map_err(String::from)?;
    save_header(&paths, &updated_header).map_err(String::from)?;

    let _ = audit::record_audit_event(
        &sess.conn,
        &sess.keys,
        "CREDENTIALS_ROTATED",
        None,
        json!({
            "key_version": updated_header.key_version,
            "recovery_rotated": rotate_recovery_key
        }),
    );
    sess.header = updated_header;

    Ok(new_recovery)
}

#[tauri::command]
pub fn update_security_settings(
    state: State<'_, AppState>,
    auto_lock_minutes: u32,
    enable_dpapi: bool,
) -> Result<VaultStatus, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let paths = guard.paths.clone();
    let mins = auto_lock_minutes.clamp(1, 240);
    guard.auto_lock_minutes = mins;

    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;

    queries::set_setting(&sess.conn, "auto_lock_minutes", &mins.to_string())
        .map_err(String::from)?;

    if enable_dpapi && sess.header.dpapi_wrapped_vmk_b64.is_none() {
        let mut entropy = [0u8; 32];
        OsRng.fill_bytes(&mut entropy);
        let wrapped =
            dpapi::dpapi_protect(sess.keys.vmk_ref(), &entropy).map_err(String::from)?;
        sess.header.dpapi_wrapped_vmk_b64 = Some(B64.encode(wrapped));
        sess.header.dpapi_entropy_b64 = Some(B64.encode(entropy));
        save_header(&paths, &sess.header).map_err(String::from)?;
    } else if !enable_dpapi && sess.header.dpapi_wrapped_vmk_b64.is_some() {
        sess.header.dpapi_wrapped_vmk_b64 = None;
        sess.header.dpapi_entropy_b64 = None;
        save_header(&paths, &sess.header).map_err(String::from)?;
    }

    let _ = audit::record_audit_event(
        &sess.conn,
        &sess.keys,
        "SECURITY_SETTINGS_UPDATED",
        None,
        json!({ "auto_lock_minutes": mins, "dpapi_enabled": enable_dpapi }),
    );

    Ok(VaultStatus {
        initialized: true,
        unlocked: true,
        vault_root: paths.root.display().to_string(),
        auto_lock_minutes: mins,
        failed_attempts: 0,
        lockout_until_epoch: None,
        dpapi_enabled: sess.header.dpapi_wrapped_vmk_b64.is_some(),
        key_version: sess.header.key_version,
    })
}

#[tauri::command]
pub fn get_dashboard_stats(state: State<'_, AppState>) -> Result<DashboardStats, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::get_dashboard_stats(&sess.conn, &guard.paths).map_err(String::from)
}

#[tauri::command]
pub fn list_contacts(
    state: State<'_, AppState>,
    platform: Option<String>,
) -> Result<Vec<ContactRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    let pf = platform.as_deref().filter(|p| *p != "all");
    queries::list_contacts(&sess.conn, pf).map_err(String::from)
}

#[tauri::command]
pub fn link_contacts(
    state: State<'_, AppState>,
    contact_id_a: String,
    contact_id_b: String,
) -> Result<String, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    let grp = queries::link_contacts(&sess.conn, &contact_id_a, &contact_id_b).map_err(String::from)?;
    let _ = audit::record_audit_event(
        &sess.conn,
        &sess.keys,
        "CONTACTS_LINKED",
        Some(&grp),
        json!({ "contact_a": contact_id_a, "contact_b": contact_id_b }),
    );
    Ok(grp)
}

#[tauri::command]
pub fn unlink_contact(state: State<'_, AppState>, contact_id: String) -> Result<(), String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::unlink_contact(&sess.conn, &contact_id).map_err(String::from)?;
    let _ = audit::record_audit_event(
        &sess.conn,
        &sess.keys,
        "CONTACT_UNLINKED",
        Some(&contact_id),
        json!({}),
    );
    Ok(())
}

#[tauri::command]
pub fn list_conversations(
    state: State<'_, AppState>,
    platform: Option<String>,
) -> Result<Vec<ConversationSummary>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    let pf = platform.as_deref().filter(|p| *p != "all");
    queries::list_conversations(&sess.conn, pf).map_err(String::from)
}

#[tauri::command]
pub fn get_conversation_messages(
    state: State<'_, AppState>,
    conversation_id: String,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<MessageRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::get_conversation_messages(
        &sess.conn,
        &conversation_id,
        limit.unwrap_or(500),
        offset.unwrap_or(0),
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn get_timeline(
    state: State<'_, AppState>,
    platform: Option<String>,
    contact_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<MessageRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::get_timeline_messages(
        &sess.conn,
        platform.as_deref(),
        contact_id.as_deref(),
        limit.unwrap_or(200),
        offset.unwrap_or(0),
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn search_messages(
    state: State<'_, AppState>,
    query: SearchQuery,
) -> Result<Vec<SearchResultItem>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::search_messages(&sess.conn, &query).map_err(String::from)
}

#[tauri::command]
pub fn list_media(
    state: State<'_, AppState>,
    platform: Option<String>,
    media_type: Option<String>,
    search: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<AttachmentRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_media(
        &sess.conn,
        platform.as_deref(),
        media_type.as_deref(),
        search.as_deref(),
        limit.unwrap_or(200),
        offset.unwrap_or(0),
    )
    .map_err(String::from)
}

/// Decrypt an attachment on-demand in memory and return a base64 data URL for in-app preview.
/// Never writes plaintext media to disk or exposes it to external applications.
#[tauri::command]
pub fn get_decrypted_media_preview(
    state: State<'_, AppState>,
    attachment_id: String,
) -> Result<String, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;

    let (platform, mime_opt, rel_opt, is_missing): (String, Option<String>, Option<String>, i64) =
        sess.conn
            .query_row(
                "SELECT platform, mime_type, encrypted_rel_path, is_missing FROM attachments WHERE id = ?1",
                rusqlite::params![attachment_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|_| TraceVaultError::NotFound("Attachment not found".into()).to_string())?;

    if is_missing != 0 {
        return Err("Attachment is marked missing and was not included in the source export.".into());
    }
    let rel = rel_opt.ok_or_else(|| "Attachment has no encrypted storage path".to_string())?;
    let full = guard.paths.resolve_vault_rel(&rel).map_err(String::from)?;
    let aad = format!("media:{}:{}", platform, attachment_id);
    let bytes = cipher::decrypt_file_to_vec(&sess.keys.media_key, &full, aad.as_bytes())
        .map_err(String::from)?;

    let mime = mime_opt.unwrap_or_else(|| "application/octet-stream".into());
    Ok(format!("data:{};base64,{}", mime, B64.encode(bytes)))
}

#[tauri::command]
pub fn import_export_path(
    state: State<'_, AppState>,
    source_path: String,
    platform: String,
) -> Result<ImportJobRecord, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let paths = guard.paths.clone();
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    import::run_import(
        &mut sess.conn,
        &paths,
        &sess.keys,
        &PathBuf::from(source_path),
        &platform,
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn scan_import_inbox(state: State<'_, AppState>) -> Result<Vec<ImportJobRecord>, String> {
    let mut guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let paths = guard.paths.clone();
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    import::scan_and_import_inbox(&mut sess.conn, &paths, &sess.keys).map_err(String::from)
}

#[tauri::command]
pub fn list_import_jobs(state: State<'_, AppState>) -> Result<Vec<ImportJobRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_import_jobs(&sess.conn).map_err(String::from)
}

#[tauri::command]
pub fn list_import_errors(
    state: State<'_, AppState>,
    job_id: String,
) -> Result<Vec<ImportErrorRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_import_errors(&sess.conn, &job_id).map_err(String::from)
}

#[tauri::command]
pub fn list_scheduled_jobs(state: State<'_, AppState>) -> Result<Vec<ScheduledJobRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_scheduled_jobs(&sess.conn).map_err(String::from)
}

#[tauri::command]
pub fn update_scheduled_job(
    state: State<'_, AppState>,
    job_id: String,
    interval_hours: i64,
    enabled: bool,
    target_path: Option<String>,
    sync_windows_scheduler: bool,
) -> Result<ScheduledJobRecord, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    scheduler::update_scheduled_job(
        &sess.conn,
        &sess.keys,
        &job_id,
        interval_hours,
        enabled,
        target_path.as_deref(),
        sync_windows_scheduler,
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn run_integrity_verification(
    state: State<'_, AppState>,
) -> Result<IntegrityVerificationReport, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    integrity::verify_vault_integrity(&sess.conn, &guard.paths, &sess.header, &sess.keys)
        .map_err(String::from)
}

#[tauri::command]
pub fn create_encrypted_backup(
    state: State<'_, AppState>,
    backup_type: String,
    destination_root: Option<String>,
) -> Result<BackupJobRecord, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    let dest = destination_root
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    backup::create_encrypted_backup(
        &sess.conn,
        &guard.paths,
        &sess.keys,
        &backup_type,
        dest.as_deref(),
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn list_backup_jobs(state: State<'_, AppState>) -> Result<Vec<BackupJobRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_backup_jobs(&sess.conn).map_err(String::from)
}

#[tauri::command]
pub fn test_backup_restore(
    state: State<'_, AppState>,
    backup_id: String,
) -> Result<BackupRestoreTestResult, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    backup::test_backup_restore(&sess.conn, &sess.header, &sess.keys, &backup_id)
        .map_err(String::from)
}

#[tauri::command]
pub fn generate_evidence_report(
    state: State<'_, AppState>,
    conversation_id: String,
    output_path: Option<String>,
) -> Result<EvidenceReportResult, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    let out = output_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    report::generate_conversation_pdf_report(
        &sess.conn,
        &guard.paths,
        &sess.header,
        &sess.keys,
        &conversation_id,
        out,
    )
    .map_err(String::from)
}

#[tauri::command]
pub fn list_audit_events(
    state: State<'_, AppState>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<AuditEventRecord>, String> {
    let guard = state.0.lock().map_err(|_| "State lock poisoned".to_string())?;
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| TraceVaultError::VaultLocked.to_string())?;
    queries::list_audit_events(&sess.conn, limit.unwrap_or(200), offset.unwrap_or(0))
        .map_err(String::from)
}
