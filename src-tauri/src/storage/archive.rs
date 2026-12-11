use crate::error::{TraceVaultError, VaultResult};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

/// Configurable archive extraction safety limits to prevent ZIP bombs and resource exhaustion.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveSafetyLimits {
    pub max_entries: usize,
    pub max_single_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_compression_ratio: f64,
}

impl Default for ArchiveSafetyLimits {
    fn default() -> Self {
        Self {
            max_entries: 50_000,
            max_single_file_bytes: 512 * 1024 * 1024, // 512 MiB
            max_total_bytes: 2 * 1024 * 1024 * 1024,  // 2 GiB
            max_compression_ratio: 100.0,
        }
    }
}

/// Windows reserved device filenames that must never be created on disk.
const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate and sanitize an archive entry relative path against:
/// - Directory traversal (`..`, absolute paths, drive letters)
/// - Null bytes and control characters
/// - Windows reserved device names
pub fn sanitize_archive_rel_path(raw_name: &str) -> VaultResult<PathBuf> {
    if raw_name.contains('\0') {
        return Err(TraceVaultError::UnsafeArchive(
            "Archive entry contains null byte".into(),
        ));
    }
    let normalized = raw_name.replace('\\', "/");
    let path = Path::new(&normalized);
    let mut clean = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(TraceVaultError::UnsafeArchive(
                        "Invalid path component in archive".into(),
                    ));
                }
                if s.contains(':') || s.chars().any(|c| c.is_control()) {
                    return Err(TraceVaultError::UnsafeArchive(format!(
                        "Unsafe characters in archive entry: {}",
                        s
                    )));
                }
                let stem = s.split('.').next().unwrap_or("").to_uppercase();
                if WINDOWS_RESERVED.contains(&stem.as_str()) {
                    return Err(TraceVaultError::UnsafeArchive(format!(
                        "Windows reserved filename in archive: {}",
                        s
                    )));
                }
                // Strip trailing dots/spaces (Windows filesystem quirk)
                let trimmed = s.trim_end_matches(|c| c == '.' || c == ' ');
                if trimmed.is_empty() {
                    return Err(TraceVaultError::UnsafeArchive(
                        "Empty filename after trimming".into(),
                    ));
                }
                clean.push(trimmed);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TraceVaultError::UnsafeArchive(format!(
                    "Path traversal attempt rejected: {}",
                    raw_name
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(TraceVaultError::UnsafeArchive("Empty archive entry path".into()));
    }
    Ok(clean)
}

/// Safely extract a ZIP archive into `dest_dir` while enforcing ZIP-bomb limits,
/// path traversal protection, and rejecting symlinks.
/// Returns the list of extracted file paths (relative to `dest_dir`).
pub fn safe_extract_zip(
    zip_path: &Path,
    dest_dir: &Path,
    limits: ArchiveSafetyLimits,
) -> VaultResult<Vec<PathBuf>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| TraceVaultError::UnsafeArchive(format!("Invalid or corrupt ZIP: {}", e)))?;

    if archive.len() > limits.max_entries {
        return Err(TraceVaultError::UnsafeArchive(format!(
            "Archive exceeds maximum entry limit ({} > {})",
            archive.len(),
            limits.max_entries
        )));
    }

    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;
    let mut extracted = Vec::new();
    let mut total_written: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
            TraceVaultError::UnsafeArchive(format!("Failed to read ZIP entry {}: {}", i, e))
        })?;

        // Reject Unix symlinks inside ZIP archives (mode 0o120000)
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(TraceVaultError::UnsafeArchive(
                    "Symlink entry inside archive rejected".into(),
                ));
            }
        }

        let raw_name = entry.name().to_string();
        if raw_name.ends_with('/') || entry.is_dir() {
            if !raw_name.trim_matches('/').is_empty() {
                let rel = sanitize_archive_rel_path(&raw_name)?;
                fs::create_dir_all(canonical_dest.join(rel))?;
            }
            continue;
        }

        // Check declared metadata limits first
        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size > limits.max_single_file_bytes {
            return Err(TraceVaultError::UnsafeArchive(format!(
                "Archive entry exceeds max single file size ({} bytes)",
                declared_size
            )));
        }
        if declared_size > 1024 * 1024 && compressed_size > 0 {
            let ratio = (declared_size as f64) / (compressed_size as f64);
            if ratio > limits.max_compression_ratio {
                return Err(TraceVaultError::UnsafeArchive(format!(
                    "Suspicious compression ratio ({:.1}:1) — possible ZIP bomb",
                    ratio
                )));
            }
        }

        let rel_path = sanitize_archive_rel_path(&raw_name)?;
        let out_path = canonical_dest.join(&rel_path);
        if !out_path.starts_with(&canonical_dest) {
            return Err(TraceVaultError::UnsafeArchive(
                "Resolved extraction path escaped destination directory".into(),
            ));
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Stream-copy while strictly counting ACTUAL decompressed bytes (defeats forged ZIP headers!)
        let mut out_file = File::create(&out_path)?;
        let mut buf = [0u8; 64 * 1024];
        let mut entry_written: u64 = 0;

        loop {
            let n = entry.read(&mut buf).map_err(|e| {
                TraceVaultError::UnsafeArchive(format!("Corrupt compressed stream: {}", e))
            })?;
            if n == 0 {
                break;
            }
            entry_written = entry_written.saturating_add(n as u64);
            total_written = total_written.saturating_add(n as u64);

            if entry_written > limits.max_single_file_bytes {
                let _ = fs::remove_file(&out_path);
                return Err(TraceVaultError::UnsafeArchive(
                    "Actual decompressed entry size exceeded limit (ZIP bomb)".into(),
                ));
            }
            if total_written > limits.max_total_bytes {
                let _ = fs::remove_file(&out_path);
                return Err(TraceVaultError::UnsafeArchive(
                    "Actual total decompressed archive size exceeded limit (ZIP bomb)".into(),
                ));
            }
            if entry_written > 1024 * 1024 && compressed_size > 0 {
                let actual_ratio = (entry_written as f64) / (compressed_size as f64);
                if actual_ratio > limits.max_compression_ratio {
                    let _ = fs::remove_file(&out_path);
                    return Err(TraceVaultError::UnsafeArchive(format!(
                        "Actual compression ratio ({:.1}:1) exceeded safety limit (ZIP bomb)",
                        actual_ratio
                    )));
                }
            }
            out_file.write_all(&buf[..n])?;
        }

        extracted.push(rel_path);
    }

    Ok(extracted)
}

/// Inspect a ZIP archive without extracting to check if it contains files matching a predicate.
pub fn list_zip_entries(zip_path: &Path) -> VaultResult<Vec<String>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| TraceVaultError::UnsafeArchive(format!("Invalid ZIP: {}", e)))?;
    let mut names = Vec::with_capacity(archive.len().min(10000));
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            names.push(entry.name().to_string());
        }
    }
    Ok(names)
}
