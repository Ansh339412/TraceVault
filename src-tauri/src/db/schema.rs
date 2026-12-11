pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS platforms (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL
);

INSERT OR IGNORE INTO platforms (id, display_name) VALUES ('whatsapp', 'WhatsApp');
INSERT OR IGNORE INTO platforms (id, display_name) VALUES ('instagram', 'Instagram');

CREATE TABLE IF NOT EXISTS source_files (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL REFERENCES platforms(id),
    original_filename TEXT NOT NULL,
    original_path TEXT NOT NULL,
    encrypted_rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    encrypted_size_bytes INTEGER NOT NULL,
    imported_at TEXT NOT NULL,
    provenance_note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_files_sha256 ON source_files(sha256);
CREATE INDEX IF NOT EXISTS idx_source_files_platform ON source_files(platform);

CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL REFERENCES platforms(id),
    display_name TEXT NOT NULL,
    username TEXT,
    phone_number TEXT,
    platform_user_id TEXT,
    profile_metadata_json TEXT,
    linked_group_id TEXT,
    first_observed_at TEXT,
    last_observed_at TEXT,
    source_file_id TEXT REFERENCES source_files(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_contacts_platform ON contacts(platform);
CREATE INDEX IF NOT EXISTS idx_contacts_display_name ON contacts(display_name);
CREATE INDEX IF NOT EXISTS idx_contacts_username ON contacts(username);
CREATE INDEX IF NOT EXISTS idx_contacts_linked_group ON contacts(linked_group_id);

CREATE TABLE IF NOT EXISTS contact_identity_history (
    id TEXT PRIMARY KEY,
    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    field_name TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    source_file_id TEXT REFERENCES source_files(id)
);
CREATE INDEX IF NOT EXISTS idx_contact_id_hist_contact ON contact_identity_history(contact_id);

CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL REFERENCES platforms(id),
    external_thread_id TEXT,
    title TEXT NOT NULL,
    is_group INTEGER NOT NULL DEFAULT 0,
    first_message_at TEXT,
    last_message_at TEXT,
    source_file_id TEXT NOT NULL REFERENCES source_files(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conversations_platform ON conversations(platform);
CREATE INDEX IF NOT EXISTS idx_conversations_last_msg ON conversations(last_message_at);

CREATE TABLE IF NOT EXISTS conversation_participants (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    joined_at TEXT,
    PRIMARY KEY (conversation_id, contact_id)
);
CREATE INDEX IF NOT EXISTS idx_conv_part_contact ON conversation_participants(contact_id);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    original_message_id TEXT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    platform TEXT NOT NULL REFERENCES platforms(id),
    sender_id TEXT REFERENCES contacts(id),
    sender_display_name TEXT,
    original_timestamp_text TEXT NOT NULL,
    normalized_timestamp TEXT,
    timezone_info TEXT,
    message_type TEXT NOT NULL,
    text_content TEXT,
    source_file_id TEXT NOT NULL REFERENCES source_files(id),
    imported_at TEXT NOT NULL,
    provenance_note TEXT,
    dedupe_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id);
CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_messages_platform ON messages(platform);
CREATE INDEX IF NOT EXISTS idx_messages_norm_ts ON messages(normalized_timestamp);
CREATE INDEX IF NOT EXISTS idx_messages_type ON messages(message_type);
CREATE INDEX IF NOT EXISTS idx_messages_source ON messages(source_file_id);

-- Encrypted-at-rest FTS5 full-text search index (stored inside SQLCipher vault.db.enc)
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    message_id UNINDEXED,
    conversation_id UNINDEXED,
    platform UNINDEXED,
    sender_display_name,
    text_content,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    platform TEXT NOT NULL REFERENCES platforms(id),
    media_type TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    mime_type TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    is_missing INTEGER NOT NULL DEFAULT 0,
    missing_reason TEXT,
    encrypted_rel_path TEXT,
    integrity_status TEXT NOT NULL DEFAULT 'unverified',
    source_file_id TEXT NOT NULL REFERENCES source_files(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id);
CREATE INDEX IF NOT EXISTS idx_attachments_conversation ON attachments(conversation_id);
CREATE INDEX IF NOT EXISTS idx_attachments_platform ON attachments(platform);
CREATE INDEX IF NOT EXISTS idx_attachments_type ON attachments(media_type);
CREATE INDEX IF NOT EXISTS idx_attachments_sha256 ON attachments(sha256);

CREATE TABLE IF NOT EXISTS shared_content (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL,
    source_url TEXT NOT NULL,
    title TEXT,
    owner_handle TEXT,
    note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shared_content_message ON shared_content(message_id);

CREATE TABLE IF NOT EXISTS import_jobs (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    source_path TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    conversations_imported INTEGER NOT NULL DEFAULT 0,
    messages_imported INTEGER NOT NULL DEFAULT 0,
    messages_skipped_duplicate INTEGER NOT NULL DEFAULT 0,
    attachments_imported INTEGER NOT NULL DEFAULT 0,
    attachments_missing INTEGER NOT NULL DEFAULT 0,
    errors_count INTEGER NOT NULL DEFAULT 0,
    original_sha256 TEXT,
    summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_import_jobs_started ON import_jobs(started_at);

CREATE TABLE IF NOT EXISTS import_errors (
    id TEXT PRIMARY KEY,
    import_job_id TEXT NOT NULL REFERENCES import_jobs(id) ON DELETE CASCADE,
    severity TEXT NOT NULL,
    location TEXT,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_import_errors_job ON import_errors(import_job_id);

CREATE TABLE IF NOT EXISTS integrity_manifests (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    item_count INTEGER NOT NULL,
    canonical_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrity_items (
    id TEXT PRIMARY KEY,
    manifest_id TEXT NOT NULL REFERENCES integrity_manifests(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    verified_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_integrity_items_manifest ON integrity_items(manifest_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    seq_num INTEGER NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    object_id TEXT,
    metadata_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_seq ON audit_events(seq_num);

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    job_type TEXT NOT NULL,
    schedule_expr TEXT NOT NULL,
    interval_hours INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    windows_task_name TEXT NOT NULL UNIQUE,
    registered_in_os INTEGER NOT NULL DEFAULT 0,
    last_run_at TEXT,
    last_status TEXT,
    next_run_at TEXT,
    target_path TEXT
);

CREATE TABLE IF NOT EXISTS backup_jobs (
    id TEXT PRIMARY KEY,
    backup_type TEXT NOT NULL,
    destination_path TEXT NOT NULL,
    status TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    file_count INTEGER NOT NULL DEFAULT 0,
    manifest_sha256 TEXT,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    restore_tested_at TEXT,
    notes TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_jobs_created ON backup_jobs(created_at);

CREATE TABLE IF NOT EXISTS vault_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;
