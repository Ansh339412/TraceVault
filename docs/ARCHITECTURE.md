# TraceVault Architecture

## 1. System Topology

TraceVault is a single-user, offline-first Windows 11 desktop application built on **Tauri 2**:

- **Frontend (WebView2)**: React 19 + TypeScript + Tailwind CSS v4 + Framer Motion + Lucide icons. Contains zero direct filesystem, database, or cryptographic key access. All operations execute via typed Tauri IPC commands (`src/lib/tauri.ts`).
- **Backend (Native Rust)**: Owns the in-memory `ActiveVaultKeys` ring, SQLCipher database connection (`vault.db.enc`), XChaCha20-Poly1305 file encryption, safe ZIP extraction, WhatsApp/Instagram parsers, integrity/audit engine, encrypted backup manager, PDF report generator, and Windows Task Scheduler CLI bridge.
- **Headless Scheduled Runner**: Invoking `tracevault.exe --run-scheduled-job <job_id>` runs configured background tasks without launching the GUI window (requires explicit user opt-in to Windows DPAPI key wrapping in Security Settings).

## 2. Vault Directory Layout

```text
%LOCALAPPDATA%\TraceVault\
├── Vault/
│   ├── key_header.json            # Argon2id salts, wrapped VMK, Ed25519 public key (zero plaintext secrets)
│   ├── vault.db.enc               # SQLCipher-encrypted SQLite DB + encrypted FTS5 search index
│   ├── Originals/
│   │   ├── WhatsApp/              # Byte-for-byte XChaCha20-Poly1305 encrypted original exports
│   │   └── Instagram/
│   ├── Contacts/
│   │   ├── WhatsApp/<contact_id>/ # Encrypted media attachments keyed by stable internal contact ID
│   │   └── Instagram/<contact_id>/
│   ├── Manifests/                 # Canonical Ed25519-signed integrity manifests
│   ├── Audit/
│   └── Reports/                   # Generated PDF evidence reports
├── Import_Inbox/
│   ├── WhatsApp/                  # User drop folder monitored by scheduled inbox checks
│   └── Instagram/
├── Encrypted_Backups/             # Timestamped, SHA-256 verified, Ed25519-signed backups
├── Recovery/
└── Logs/
```

## 3. Database Schema

`vault.db.enc` is encrypted with SQLCipher 4 (`PRAGMA key = "x'<HKDF-db-key>'"`, `PRAGMA secure_delete = ON`, `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`).

Normalized tables:
- `platforms`, `source_files`
- `contacts`, `contact_identity_history`
- `conversations`, `conversation_participants`
- `messages` (unique `dedupe_hash`, separate `original_timestamp_text` and `normalized_timestamp`, `source_file_id`, `imported_at`)
- `messages_fts` (SQLite FTS5 virtual table stored inside the encrypted database)
- `attachments`, `shared_content`
- `import_jobs`, `import_errors`
- `integrity_manifests`, `integrity_items`
- `audit_events` (sequential HMAC-SHA256 hash chain)
- `scheduled_jobs`, `backup_jobs`, `vault_settings`

## 4. Import Pipeline

1. **Platform Detection**: Auto-detects WhatsApp (`.txt`/`.zip`) or Instagram (`message_1.json`/`.html`/`.zip`) or uses explicit selection.
2. **Original Preservation**: Streams the original export into `Vault/Originals/<Platform>/<src_id>.orig.enc` via chunked XChaCha20-Poly1305 while computing its plaintext SHA-256.
3. **Safe Extraction**: ZIP archives are extracted to an ephemeral `.staging/` folder using `safe_extract_zip`, enforcing entry limits, single-file & total byte limits, actual decompressed compression-ratio checks, symlink rejection, and path-traversal / Windows-reserved-name sanitization. The staging folder is removed on drop.
4. **Atomic Transaction**: All contacts, identity history entries, conversations, messages, FTS5 rows, encrypted media references, and shared content records are committed in a single SQLite transaction.
5. **Integrity Anchoring**: A fresh Ed25519-signed manifest and HMAC-chained audit event are recorded upon commit.
