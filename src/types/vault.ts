export type PageId =
  | 'onboarding'
  | 'setup-password'
  | 'recovery-key'
  | 'unlock'
  | 'dashboard'
  | 'whatsapp'
  | 'instagram'
  | 'contacts'
  | 'conversation'
  | 'media'
  | 'search'
  | 'timeline'
  | 'import'
  | 'scheduler'
  | 'integrity'
  | 'backups'
  | 'reports'
  | 'security'
  | 'audit';

export type Platform = 'whatsapp' | 'instagram';

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  vault_root: string;
  auto_lock_minutes: number;
  failed_attempts: number;
  lockout_until_epoch: number | null;
  dpapi_enabled: boolean;
  key_version: number;
}

export interface VaultInitResult {
  recovery_key: string;
  vault_root: string;
  key_version: number;
  created_at: string;
}

export interface DashboardStats {
  total_contacts: number;
  whatsapp_conversations: number;
  instagram_conversations: number;
  total_messages: number;
  media_count: number;
  encrypted_storage_bytes: number;
  latest_import_at: string | null;
  latest_import_status: string | null;
  next_scheduled_check: string | null;
  last_backup_at: string | null;
  last_backup_status: string | null;
  last_integrity_check_at: string | null;
  last_integrity_status: string | null;
  security_alerts: SecurityAlert[];
}

export interface SecurityAlert {
  id: string;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  description: string;
  created_at: string;
}

export interface ContactRecord {
  id: string;
  platform: Platform;
  display_name: string;
  username: string | null;
  phone_number: string | null;
  platform_user_id: string | null;
  linked_group_id: string | null;
  first_observed_at: string | null;
  last_observed_at: string | null;
  conversation_count: number;
  message_count: number;
  media_count: number;
  identity_history: IdentityHistoryEntry[];
}

export interface IdentityHistoryEntry {
  field_name: string;
  old_value: string | null;
  new_value: string;
  observed_at: string;
}

export interface ConversationSummary {
  id: string;
  platform: Platform;
  title: string;
  is_group: boolean;
  participant_count: number;
  message_count: number;
  media_count: number;
  first_message_at: string | null;
  last_message_at: string | null;
  source_file_id: string;
}

export interface AttachmentRecord {
  id: string;
  message_id: string;
  conversation_id: string;
  platform: Platform;
  media_type: 'image' | 'video' | 'audio' | 'voice_note' | 'document' | 'other';
  original_filename: string;
  mime_type: string | null;
  size_bytes: number;
  sha256: string | null;
  is_missing: boolean;
  missing_reason: string | null;
  encrypted_rel_path: string | null;
  integrity_status: 'verified' | 'missing' | 'mismatch' | 'unverified';
  created_at: string;
  sender_name: string | null;
}

export interface SharedContentRecord {
  id: string;
  message_id: string;
  content_type: 'reel' | 'post' | 'link' | 'story' | 'other';
  source_url: string;
  title: string | null;
  owner_handle: string | null;
  note: string;
}

export interface MessageRecord {
  id: string;
  original_message_id: string | null;
  conversation_id: string;
  platform: Platform;
  sender_id: string | null;
  sender_display_name: string | null;
  original_timestamp_text: string;
  normalized_timestamp: string | null;
  timezone_info: string | null;
  message_type: 'text' | 'media' | 'system' | 'shared_content' | 'call' | 'unknown';
  text_content: string | null;
  source_file_id: string;
  imported_at: string;
  provenance_note: string | null;
  attachments: AttachmentRecord[];
  shared_contents: SharedContentRecord[];
}

export interface SearchQuery {
  query: string;
  platform: Platform | 'all';
  contact_id: string | null;
  date_from: string | null;
  date_to: string | null;
  message_type: string | null;
  has_attachment: boolean | null;
  source_file_id: string | null;
  limit: number;
  offset: number;
}

export interface SearchResultItem {
  message: MessageRecord;
  conversation_title: string;
  snippet: string;
}

export interface ImportJobRecord {
  id: string;
  platform: Platform | 'auto';
  source_path: string;
  status: 'running' | 'completed' | 'completed_with_warnings' | 'failed';
  started_at: string;
  finished_at: string | null;
  conversations_imported: number;
  messages_imported: number;
  messages_skipped_duplicate: number;
  attachments_imported: number;
  attachments_missing: number;
  errors_count: number;
  original_sha256: string | null;
  summary: string | null;
}

export interface ImportErrorRecord {
  id: string;
  import_job_id: string;
  severity: 'warning' | 'error';
  location: string | null;
  message: string;
  created_at: string;
}

export interface ScheduledJobRecord {
  id: string;
  name: string;
  job_type: 'inbox_import' | 'backup_verify' | 'integrity_full' | 'external_backup';
  schedule_expr: string;
  interval_hours: number;
  enabled: boolean;
  windows_task_name: string;
  registered_in_os: boolean;
  last_run_at: string | null;
  last_status: string | null;
  next_run_at: string | null;
  target_path: string | null;
}

export interface IntegrityVerificationReport {
  manifest_id: string;
  verified_at: string;
  overall_status: 'passed' | 'issues_detected';
  total_items_checked: number;
  valid_items: number;
  missing_files: IntegrityIssue[];
  modified_files: IntegrityIssue[];
  manifest_signature_valid: boolean;
  audit_chain_valid: boolean;
  audit_events_checked: number;
  missing_attachments_count: number;
  incomplete_imports_count: number;
  disclaimer: string;
}

export interface IntegrityIssue {
  item_type: string;
  object_id: string;
  label: string;
  expected_sha256: string | null;
  actual_sha256: string | null;
  reason: string;
}

export interface BackupJobRecord {
  id: string;
  backup_type: 'full' | 'incremental';
  destination_path: string;
  status: 'verified' | 'failed' | 'in_progress';
  size_bytes: number;
  file_count: number;
  manifest_sha256: string | null;
  created_at: string;
  verified_at: string | null;
  restore_tested_at: string | null;
  notes: string | null;
}

export interface BackupRestoreTestResult {
  backup_id: string;
  passed: boolean;
  files_verified: number;
  db_decryption_ok: boolean;
  manifest_signature_ok: boolean;
  tested_at: string;
  details: string;
}

export interface AuditEventRecord {
  id: string;
  seq_num: number;
  event_type: string;
  created_at: string;
  prev_hash: string;
  event_hash: string;
  object_id: string | null;
  metadata_json: string;
}

export interface EvidenceReportResult {
  report_id: string;
  output_path: string;
  report_sha256: string;
  message_count: number;
  attachment_count: number;
  generated_at: string;
  integrity_status: string;
}
