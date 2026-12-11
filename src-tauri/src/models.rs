use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub vault_root: String,
    pub auto_lock_minutes: u32,
    pub failed_attempts: u32,
    pub lockout_until_epoch: Option<i64>,
    pub dpapi_enabled: bool,
    pub key_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInitResult {
    pub recovery_key: String,
    pub vault_root: String,
    pub key_version: u32,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: String,
    pub severity: String, // "info" | "warning" | "critical"
    pub title: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardStats {
    pub total_contacts: i64,
    pub whatsapp_conversations: i64,
    pub instagram_conversations: i64,
    pub total_messages: i64,
    pub media_count: i64,
    pub encrypted_storage_bytes: u64,
    pub latest_import_at: Option<String>,
    pub latest_import_status: Option<String>,
    pub next_scheduled_check: Option<String>,
    pub last_backup_at: Option<String>,
    pub last_backup_status: Option<String>,
    pub last_integrity_check_at: Option<String>,
    pub last_integrity_status: Option<String>,
    pub security_alerts: Vec<SecurityAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityHistoryEntry {
    pub field_name: String,
    pub old_value: Option<String>,
    pub new_value: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    pub platform: String,
    pub display_name: String,
    pub username: Option<String>,
    pub phone_number: Option<String>,
    pub platform_user_id: Option<String>,
    pub linked_group_id: Option<String>,
    pub first_observed_at: Option<String>,
    pub last_observed_at: Option<String>,
    pub conversation_count: i64,
    pub message_count: i64,
    pub media_count: i64,
    pub identity_history: Vec<IdentityHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationSummary {
    pub id: String,
    pub platform: String,
    pub title: String,
    pub is_group: bool,
    pub participant_count: i64,
    pub message_count: i64,
    pub media_count: i64,
    pub first_message_at: Option<String>,
    pub last_message_at: Option<String>,
    pub source_file_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub id: String,
    pub message_id: String,
    pub conversation_id: String,
    pub platform: String,
    pub media_type: String,
    pub original_filename: String,
    pub mime_type: Option<String>,
    pub size_bytes: i64,
    pub sha256: Option<String>,
    pub is_missing: bool,
    pub missing_reason: Option<String>,
    pub encrypted_rel_path: Option<String>,
    pub integrity_status: String,
    pub created_at: String,
    pub sender_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedContentRecord {
    pub id: String,
    pub message_id: String,
    pub content_type: String,
    pub source_url: String,
    pub title: Option<String>,
    pub owner_handle: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub original_message_id: Option<String>,
    pub conversation_id: String,
    pub platform: String,
    pub sender_id: Option<String>,
    pub sender_display_name: Option<String>,
    pub original_timestamp_text: String,
    pub normalized_timestamp: Option<String>,
    pub timezone_info: Option<String>,
    pub message_type: String,
    pub text_content: Option<String>,
    pub source_file_id: String,
    pub imported_at: String,
    pub provenance_note: Option<String>,
    pub attachments: Vec<AttachmentRecord>,
    pub shared_contents: Vec<SharedContentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchQuery {
    pub query: String,
    pub platform: String, // "all" | "whatsapp" | "instagram"
    pub contact_id: Option<String>,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    pub message_type: Option<String>,
    pub has_attachment: Option<bool>,
    pub source_file_id: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResultItem {
    pub message: MessageRecord,
    pub conversation_title: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportJobRecord {
    pub id: String,
    pub platform: String,
    pub source_path: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub conversations_imported: i64,
    pub messages_imported: i64,
    pub messages_skipped_duplicate: i64,
    pub attachments_imported: i64,
    pub attachments_missing: i64,
    pub errors_count: i64,
    pub original_sha256: Option<String>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportErrorRecord {
    pub id: String,
    pub import_job_id: String,
    pub severity: String,
    pub location: Option<String>,
    pub message: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledJobRecord {
    pub id: String,
    pub name: String,
    pub job_type: String,
    pub schedule_expr: String,
    pub interval_hours: i64,
    pub enabled: bool,
    pub windows_task_name: String,
    pub registered_in_os: bool,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub next_run_at: Option<String>,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityIssue {
    pub item_type: String,
    pub object_id: String,
    pub label: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityVerificationReport {
    pub manifest_id: String,
    pub verified_at: String,
    pub overall_status: String,
    pub total_items_checked: i64,
    pub valid_items: i64,
    pub missing_files: Vec<IntegrityIssue>,
    pub modified_files: Vec<IntegrityIssue>,
    pub manifest_signature_valid: bool,
    pub audit_chain_valid: bool,
    pub audit_events_checked: i64,
    pub missing_attachments_count: i64,
    pub incomplete_imports_count: i64,
    pub disclaimer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupJobRecord {
    pub id: String,
    pub backup_type: String,
    pub destination_path: String,
    pub status: String,
    pub size_bytes: i64,
    pub file_count: i64,
    pub manifest_sha256: Option<String>,
    pub created_at: String,
    pub verified_at: Option<String>,
    pub restore_tested_at: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreTestResult {
    pub backup_id: String,
    pub passed: bool,
    pub files_verified: i64,
    pub db_decryption_ok: bool,
    pub manifest_signature_ok: bool,
    pub tested_at: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: String,
    pub seq_num: i64,
    pub event_type: String,
    pub created_at: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub object_id: Option<String>,
    pub metadata_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceReportResult {
    pub report_id: String,
    pub output_path: String,
    pub report_sha256: String,
    pub message_count: i64,
    pub attachment_count: i64,
    pub generated_at: String,
    pub integrity_status: String,
}
