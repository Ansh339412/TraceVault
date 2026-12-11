pub mod archive;

use crate::crypto::{cipher, ActiveVaultKeys};
use crate::error::{TraceVaultError, VaultResult};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub root: PathBuf,
}

impl VaultPaths {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn default_root() -> PathBuf {
        if let Ok(custom) = std::env::var("TRACEVAULT_ROOT") {
            return PathBuf::from(custom);
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("TraceVault");
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            return PathBuf::from(home).join("TraceVault");
        }
        PathBuf::from("TraceVault")
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.root.join("Vault")
    }

    pub fn db_path(&self) -> PathBuf {
        self.vault_dir().join("vault.db.enc")
    }

    pub fn key_header_path(&self) -> PathBuf {
        self.vault_dir().join("key_header.json")
    }

    pub fn originals_dir(&self, platform: &str) -> PathBuf {
        let sub = match platform {
            "whatsapp" => "WhatsApp",
            "instagram" => "Instagram",
            _ => "Other",
        };
        self.vault_dir().join("Originals").join(sub)
    }

    pub fn contacts_dir(&self, platform: &str) -> PathBuf {
        let sub = match platform {
            "whatsapp" => "WhatsApp",
            "instagram" => "Instagram",
            _ => "Other",
        };
        self.vault_dir().join("Contacts").join(sub)
    }

    pub fn manifests_dir(&self) -> PathBuf {
        self.vault_dir().join("Manifests")
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.vault_dir().join("Audit")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.vault_dir().join("Reports")
    }

    pub fn import_inbox_dir(&self, platform: &str) -> PathBuf {
        let sub = match platform {
            "whatsapp" => "WhatsApp",
            "instagram" => "Instagram",
            _ => "Other",
        };
        self.root.join("Import_Inbox").join(sub)
    }

    pub fn encrypted_backups_dir(&self) -> PathBuf {
        self.root.join("Encrypted_Backups")
    }

    pub fn recovery_dir(&self) -> PathBuf {
        self.root.join("Recovery")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("Logs")
    }

    /// Create the full structured TraceVault directory tree.
    pub fn ensure_structure(&self) -> VaultResult<()> {
        let dirs = [
            self.vault_dir(),
            self.originals_dir("whatsapp"),
            self.originals_dir("instagram"),
            self.contacts_dir("whatsapp"),
            self.contacts_dir("instagram"),
            self.manifests_dir(),
            self.audit_dir(),
            self.reports_dir(),
            self.import_inbox_dir("whatsapp"),
            self.import_inbox_dir("instagram"),
            self.encrypted_backups_dir(),
            self.recovery_dir(),
            self.logs_dir(),
        ];

        for d in &dirs {
            fs::create_dir_all(d)?;
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.key_header_path().exists() && self.db_path().exists()
    }

    /// Resolve a relative vault path safely, preventing any path traversal outside `Vault/`.
    pub fn resolve_vault_rel(&self, rel: &str) -> VaultResult<PathBuf> {
        let p = Path::new(rel);
        for comp in p.components() {
            match comp {
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => {
                    return Err(TraceVaultError::Storage(
                        "Invalid relative path traversal rejected".into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(self.vault_dir().join(p))
    }

    /// Calculate total encrypted storage bytes inside `Vault/`.
    pub fn total_encrypted_storage_bytes(&self) -> u64 {
        let mut total = 0u64;
        for entry in WalkDir::new(self.vault_dir()).into_iter().flatten() {
            if entry.file_type().is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }
}

/// Atomically write bytes to a file by writing to a sibling `.tmp` file, syncing, and renaming.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> VaultResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    // On Windows, fs::rename fails if destination exists; remove destination only after tmp is fully synced.
    if path.exists() {
        let backup_path = path.with_extension("bak_atomic");
        let _ = fs::remove_file(&backup_path);
        fs::rename(path, &backup_path)?;
        match fs::rename(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&backup_path);
                Ok(())
            }
            Err(e) => {
                let _ = fs::rename(&backup_path, path);
                let _ = fs::remove_file(&tmp_path);
                Err(e.into())
            }
        }
    } else {
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

/// Encrypt and store an original export archive byte-for-byte in `Vault/Originals/<Platform>/<source_id>.orig.enc`.
/// Returns `(rel_path, plaintext_sha256, plaintext_size, encrypted_size)`.
pub fn store_encrypted_original(
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
    platform: &str,
    source_id: &str,
    src_file: &Path,
) -> VaultResult<(String, String, u64, u64)> {
    let dir = paths.originals_dir(platform);
    fs::create_dir_all(&dir)?;
    let filename = format!("{}.orig.enc", sanitize_id(source_id));
    let dst = dir.join(&filename);
    let tmp_dst = dir.join(format!(".{}.tmp", filename));

    let aad = format!("original:{}:{}", platform, source_id);
    let (sha256, plain_size, enc_size) =
        cipher::encrypt_file(&keys.originals_key, src_file, &tmp_dst, aad.as_bytes())?;

    if dst.exists() {
        fs::remove_file(&dst)?;
    }
    fs::rename(&tmp_dst, &dst)?;

    let sub = match platform {
        "whatsapp" => "WhatsApp",
        "instagram" => "Instagram",
        _ => "Other",
    };
    let rel_path = format!("Originals/{}/{}", sub, filename);
    Ok((rel_path, sha256, plain_size, enc_size))
}

/// Encrypt and store a media attachment in `Vault/Contacts/<Platform>/<stable_contact_id>/<attachment_id>.media.enc`.
/// Returns `(rel_path, plaintext_sha256, plaintext_size, encrypted_size)`.
pub fn store_encrypted_media(
    paths: &VaultPaths,
    keys: &ActiveVaultKeys,
    platform: &str,
    stable_owner_id: &str,
    attachment_id: &str,
    src_file: &Path,
) -> VaultResult<(String, String, u64, u64)> {
    let safe_owner = sanitize_id(stable_owner_id);
    let safe_att = sanitize_id(attachment_id);
    let dir = paths.contacts_dir(platform).join(&safe_owner);
    fs::create_dir_all(&dir)?;

    let filename = format!("{}.media.enc", safe_att);
    let dst = dir.join(&filename);
    let tmp_dst = dir.join(format!(".{}.tmp", filename));

    let aad = format!("media:{}:{}", platform, attachment_id);
    let (sha256, plain_size, enc_size) =
        cipher::encrypt_file(&keys.media_key, src_file, &tmp_dst, aad.as_bytes())?;

    if dst.exists() {
        fs::remove_file(&dst)?;
    }
    fs::rename(&tmp_dst, &dst)?;

    let sub = match platform {
        "whatsapp" => "WhatsApp",
        "instagram" => "Instagram",
        _ => "Other",
    };
    let rel_path = format!("Contacts/{}/{}/{}", sub, safe_owner, filename);
    Ok((rel_path, sha256, plain_size, enc_size))
}

pub fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
