use crate::error::{TraceVaultError, VaultResult};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Generate a 256-bit cryptographically random recovery key formatted with a 16-bit SHA-256 checksum:
/// `TVRK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-CCCC`
/// (8 groups of 8 uppercase hex chars = 256 bits, plus 4-hex-char checksum = 16 bits).
pub fn generate_recovery_key() -> (Zeroizing<[u8; 32]>, String) {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *raw);
    let formatted = format_recovery_key(&raw);
    (raw, formatted)
}

pub fn format_recovery_key(raw: &[u8; 32]) -> String {
    let hex_str = hex::encode_upper(raw);
    let checksum = compute_checksum(raw);
    let mut parts = Vec::with_capacity(10);
    parts.push("TVRK".to_string());
    for chunk in hex_str.as_bytes().chunks(8) {
        parts.push(String::from_utf8_lossy(chunk).into_owned());
    }
    parts.push(checksum);
    parts.join("-")
}

/// Parse and verify a user-entered recovery key string (case-insensitive, ignores whitespace/hyphens).
pub fn parse_recovery_key(input: &str) -> VaultResult<Zeroizing<[u8; 32]>> {
    let cleaned: String = input
        .trim()
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();

    let payload = cleaned.strip_prefix("TVRK").unwrap_or(&cleaned);
    // 64 hex chars (32 bytes) + 4 hex chars (2-byte checksum) = 68 hex chars
    if payload.len() != 68 {
        return Err(TraceVaultError::InvalidRecoveryKey);
    }

    let (key_hex, checksum_hex) = payload.split_at(64);
    let decoded = hex::decode(key_hex).map_err(|_| TraceVaultError::InvalidRecoveryKey)?;
    if decoded.len() != 32 {
        return Err(TraceVaultError::InvalidRecoveryKey);
    }

    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(&decoded);

    let expected = compute_checksum(&raw);
    if expected != checksum_hex {
        return Err(TraceVaultError::InvalidRecoveryKey);
    }

    Ok(raw)
}

fn compute_checksum(raw: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracevault-recovery-checksum-v1");
    hasher.update(raw);
    let digest = hasher.finalize();
    hex::encode_upper(&digest[..2])
}
