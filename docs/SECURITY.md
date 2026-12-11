# TraceVault Security Specification

## 1. Cryptographic Primitives

All cryptography uses audited, maintained RustCrypto and dalek crates—no custom cryptographic algorithms:

| Purpose | Algorithm | Parameters / Crate |
|---|---|---|
| Password Key Derivation | Argon2id (v19) | `m = 64 MiB`, `t = 3`, `p = 4`, 256-bit random salt (`argon2`) |
| Subkey Derivation | HKDF-SHA256 | Domain-separated info strings (`hkdf`, `sha2`) |
| Authenticated Encryption | XChaCha20-Poly1305 | 192-bit CSPRNG nonces, context AAD, 64 KiB chunked streaming (`chacha20poly1305`) |
| Database Encryption | SQLCipher 4 | 256-bit raw HKDF key, `secure_delete = ON` (`rusqlite` + `bundled-sqlcipher`) |
| Integrity Hashing | SHA-256 | Streaming file digests & canonical JSON hashing (`sha2`) |
| Manifest Signing | Ed25519 | Separate signing keypair protected independently (`ed25519-dalek`) |
| Audit Log Chaining | HMAC-SHA256 | Sequential `prev_hash` + canonical metadata (`hmac`) |
| OS Key Wrapping (Optional) | Windows DPAPI | `CryptProtectData` / `CryptUnprotectData` with 256-bit random entropy (`windows-sys`) |
| Memory Hygiene | Zeroization | `zeroize::Zeroizing` on all key buffers; dropped on lock & shutdown |

## 2. Key Hierarchy

```text
Master Password ──(Argon2id + pw_salt)──▶ PW_KEK ──(XChaCha20)──▶ wraps VMK
Recovery Key    ──(Argon2id + rec_salt)─▶ REC_KEK ─(XChaCha20)──▶ wraps VMK

VMK (256-bit CSPRNG)
 ├── HKDF("tracevault-v1-sqlcipher-db-key")       ▶ SQLCipher DB key
 ├── HKDF("tracevault-v1-media-xchacha20")        ▶ Media attachment encryption key
 ├── HKDF("tracevault-v1-originals-xchacha20")    ▶ Original export archive encryption key
 ├── HKDF("tracevault-v1-audit-hmac")             ▶ Audit chain HMAC key
 ├── HKDF("tracevault-v1-backup-xchacha20")       ▶ Backup key
 └── HKDF("tracevault-v1-manifest-sign-wrap")     ▶ Wraps independent Ed25519 signing key
```

## 3. File Encryption Format (`TVENC001`)

- Bytes `0..8`: Magic `TVENC001`
- Bytes `8..32`: 24-byte random base nonce (`OsRng`)
- Bytes `32..36`: Chunk plaintext size (`u32` LE, 65,536 bytes)
- Bytes `36..`: Sequence of `[u32 LE ct_len][ciphertext || 16-byte Poly1305 tag]`
- Each chunk derives a unique nonce (`base_nonce XOR chunk_index`, final chunk flips byte 23) and binds `AAD = file_aad || chunk_index || is_final`. This prevents chunk reordering, truncation, and cross-file ciphertext substitution.

## 4. Operational Privacy Controls

- **Zero Network Calls**: No telemetry, analytics, crash reporters, external AI APIs, or cloud sync.
- **No Plaintext Search Leakage**: SQLite FTS5 resides inside `vault.db.enc`.
- **On-Demand Media Decryption**: Media previews are decrypted in memory only and returned as data URLs to the WebView—no plaintext temp media files are exposed to external apps.
- **Sanitized Logging**: Passwords, recovery keys, raw keys, and message text are never written to logs, error strings, or Windows Task Scheduler arguments.
- **Authentication Hardening**: Exponential-backoff rate limiting after 5 consecutive failed unlock attempts; automatic inactivity lock; immediate key zeroization on window close.
