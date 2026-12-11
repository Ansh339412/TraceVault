# TraceVault

**Production-Grade Personal Communication Archive & Digital Evidence Preservation System for Windows 11**

## Download for Windows 11

Download the self-contained installer from the **[Latest GitHub Release (v1.0.0)](https://github.com/Ansh339412/TraceVault/releases/latest)**:

- **Recommended (`.exe` installer)**: `TraceVault_1.0.0_x64-setup.exe`
- **Enterprise / MSI (`.msi` installer)**: `TraceVault_1.0.0_x64_en-US.msi`
- **Checksums**: `SHA256SUMS.txt`

> **Note on Windows SmartScreen**: Because this open-source release is not signed with a commercial Authenticode certificate, Windows SmartScreen may display an unrecognized app prompt on first run. Click **More info → Run anyway** after verifying the file's SHA-256 checksum against `SHA256SUMS.txt`.

---

TraceVault is an offline-first, zero-knowledge Windows desktop application built with **Tauri 2**, **Rust**, **React + TypeScript**, **SQLCipher**, **Argon2id**, and **XChaCha20-Poly1305**. It privately archives user-provided official **WhatsApp** and **Instagram** exports, preserves original files byte-for-byte in encrypted storage, maintains cryptographic integrity manifests and hash-chained audit logs, and generates formal PDF evidence reports.

> **Privacy & Provenance Principle**
> TraceVault never requests your WhatsApp or Instagram passwords, session cookies, tokens, or browser profiles. It processes only official platform data exports provided by you. SHA-256 hashes and Ed25519 signatures verify consistency with the archived copy stored inside TraceVault—they do not independently authenticate the real-world origin of an external conversation.

---

## Key Capabilities

- **Zero-Knowledge Vault Encryption**:
  - 256-bit CSPRNG Vault Master Key (VMK) wrapped with **Argon2id** (`64 MiB`, `3` iterations, `4` lanes) + **XChaCha20-Poly1305**.
  - Separate 256-bit offline Recovery Key with SHA-256 checksum (`TVRK-...`).
  - Domain-separated **HKDF-SHA256** subkeys for SQLCipher DB, encrypted media, encrypted originals, HMAC audit log, and backups.
  - Separate **Ed25519** manifest signing keypair.
  - Optional Windows **DPAPI** wrapping (`CryptProtectData`) strictly for unattended Windows Task Scheduler jobs (never replaces master password or recovery key).
  - Automatic inactivity locking, exponential-backoff lockout on failed attempts, key rotation, and memory zeroization on lock/shutdown.
- **WhatsApp Import Engine**: Android & iOS `.txt` and `.zip` exports, multi-locale timestamp normalization (original timestamp text preserved verbatim), multi-line messages, Unicode/emoji, group chats, system messages, attached media, and explicit missing/omitted media placeholders.
- **Instagram Import Engine**: Official Meta Data Download JSON (`message_1.json`, multi-part threads, automatic Meta Latin-1/UTF-8 mojibake decoding), HTML fallback, followers/following contacts, and shared Reels/Posts URL preservation with explicit provenance notes (never claims to have downloaded external videos).
- **Encrypted Storage & Safe Extraction**: ZIP-bomb protection (entry count, single-file size, total size, and actual decompressed compression-ratio enforcement), directory-traversal rejection, Windows reserved filename blocking, atomic writes, and transactional imports.
- **Offline Encrypted Search & Timeline**: SQLite **FTS5** stored inside the SQLCipher-encrypted `vault.db.enc` database (zero plaintext leakage when locked).
- **Integrity, Audit, Backups & PDF Reports**: Ed25519-signed manifests, HMAC-SHA256 hash-chained audit log, full/incremental encrypted backups with mandatory SHA-256 verification and non-destructive SQLCipher restore testing, and pure-Rust PDF evidence report generation.
- **Windows Task Scheduler Integration**: Transparent user-scoped `schtasks.exe` jobs (`TraceVault_*`) for offline `Import_Inbox` scanning, integrity checks, and backups.

---

## Windows 11 Build & Installation Prerequisites

1. **Node.js 22+ / 24+** (`npm.cmd`)
2. **Rust Toolchain** (`rustup`, `rustc >= 1.77`, `cargo` targeting `x86_64-pc-windows-msvc`)
   ```powershell
   winget install Rustlang.Rustup
   ```
3. **Microsoft C++ Build Tools (MSVC)** (Desktop development with C++ workload)
   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools
   ```
4. **OpenSSL 3 (Full Developer Package)** for `rusqlite` `bundled-sqlcipher`:
   - Install Win64 OpenSSL (Full, not Light) and set `OPENSSL_DIR=C:\Program Files\OpenSSL-Win64`.
   - *Alternative*: Install Strawberry Perl and build with `--no-default-features --features sqlcipher-vendored-openssl`.
5. **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11).

---

## Development, Testing & Packaging

```powershell
# 1. Install frontend dependencies
npm.cmd install

# 2. Typecheck & run frontend unit tests (Vitest)
npm.cmd run typecheck
npm.cmd test

# 3. Run Rust cryptographic, parser, SQLCipher, integrity, backup & PDF integration tests
cd src-tauri
cargo test
cd ..

# 4. Run desktop app in development mode
npm.cmd run tauri dev

# 5. Build production Windows 11 installer (.msi and NSIS .exe)
npm.cmd run tauri build
```

Generated Windows installers will be placed in:
- `src-tauri/target/release/bundle/msi/`
- `src-tauri/target/release/bundle/nsis/`

---

## Documentation

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [Security Specification](docs/SECURITY.md)
- [Threat Model](docs/THREAT_MODEL.md)
