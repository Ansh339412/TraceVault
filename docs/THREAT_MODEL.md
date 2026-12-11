# TraceVault Threat Model

## 1. Assets Protected

1. **Archived Communications**: Private WhatsApp and Instagram messages, contact metadata, and timestamps.
2. **Original Exported Evidence**: Byte-for-byte official ZIP/TXT/JSON/HTML exports.
3. **Media Attachments**: Photos, videos, voice notes, and documents.
4. **Cryptographic Keys**: Master password, 256-bit recovery key, VMK, derived subkeys, and Ed25519 signing key.
5. **Integrity & Audit Trail**: Signed manifests and HMAC-chained audit events.

## 2. Threat Scenarios & Mitigations

| Threat | Mitigation in TraceVault |
|---|---|
| **Offline disk theft / unauthorized file access while vault is locked** | Database (`vault.db.enc`), FTS5 search index, originals, and media are encrypted at rest with SQLCipher 4 and XChaCha20-Poly1305. Keys are derived via Argon2id (64 MiB) and zeroized on lock/shutdown. |
| **Brute-force password guessing** | Minimum 12-character 3-category password policy; Argon2id memory-hard KDF; exponential-backoff lockout after 5 failed attempts. |
| **Silent tampering or bit-rot of archived evidence** | Chunked XChaCha20-Poly1305 AEAD rejects any modified ciphertext; SHA-256 digests and Ed25519-signed manifests detect missing or altered files; HMAC-SHA256 audit chain detects log tampering or deletion. |
| **Malicious / crafted ZIP exports (ZIP bombs, Zip Slip path traversal, symlinks, Windows device names)** | `safe_extract_zip` enforces entry count, single-file size, total decompressed size, actual compression ratio, rejects symlinks, blocks `..`/absolute paths/drive prefixes/null bytes, and blocks Windows reserved names (`CON`, `NUL`, `COM1`, etc.). |
| **Plaintext leakage via search index or temp files** | FTS5 lives inside SQLCipher `vault.db.enc`. Media previews decrypt in memory without writing plaintext files to disk. Ephemeral extraction staging dirs are deleted via RAII `Drop` guard. |
| **Accidental data loss during interrupted import or backup** | Imports commit in a single SQLite transaction (`BEGIN ... COMMIT`). Backups write to fresh timestamped directories, verify every file's SHA-256 before marking verified, and never overwrite or auto-delete the only copy of evidence. |
| **Cross-platform identity conflation** | Contacts are strictly scoped per platform; TraceVault never auto-merges accounts by matching display names. Manual linking is explicit and reversible. |
| **Evidentiary misrepresentation** | Missing/omitted attachments are explicitly flagged; Instagram shared reels/posts are marked URL-only without claiming binary archival; Integrity Center and PDF reports prominently state that hashes prove consistency with the archived copy, not external authenticity. |

## 3. Out-of-Scope Threats (Explicit Boundaries)

- **Compromised OS / Kernel Malware / Keylogger while Vault is Unlocked**: If an attacker has active administrative control or a keylogger on the unlocked Windows session, they can observe plaintext in memory or capture keystrokes.
- **Loss of Both Master Password and Offline Recovery Key**: By zero-knowledge design, data cannot be recovered if both credentials are lost.
- **Authenticity of Pre-Import Source Files**: TraceVault preserves and hashes what the user imports; it cannot cryptographically prove that an export file was not altered prior to import.
