pub mod cipher;
pub mod dpapi;
pub mod recovery;

use crate::error::{TraceVaultError, VaultResult};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// OWASP-recommended Argon2id parameters: 64 MiB RAM, 3 iterations, 4 lanes.
pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;

/// On-disk key header stored in `Vault/key_header.json`.
/// Never contains plaintext passwords, recovery keys, or raw encryption keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultKeyHeader {
    pub format_version: u32,
    pub key_version: u32,
    pub created_at: String,
    pub rotated_at: Option<String>,
    pub kdf_algorithm: String,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub password_salt_b64: String,
    pub wrapped_vmk_by_password_b64: String,
    pub recovery_salt_b64: String,
    pub wrapped_vmk_by_recovery_b64: String,
    pub wrapped_signing_key_b64: String,
    pub manifest_public_key_hex: String,
    pub dpapi_wrapped_vmk_b64: Option<String>,
    pub dpapi_entropy_b64: Option<String>,
}

/// Active in-memory key ring held ONLY while the vault is unlocked.
/// All secret key material is automatically zeroized when dropped (on lock or shutdown).
pub struct ActiveVaultKeys {
    vmk: Zeroizing<[u8; 32]>,
    pub db_key: Zeroizing<[u8; 32]>,
    pub media_key: Zeroizing<[u8; 32]>,
    pub originals_key: Zeroizing<[u8; 32]>,
    pub audit_key: Zeroizing<[u8; 32]>,
    pub backup_key: Zeroizing<[u8; 32]>,
    signing_key_bytes: Zeroizing<[u8; 32]>,
    pub verifying_key: VerifyingKey,
    pub key_version: u32,
}

impl ActiveVaultKeys {
    pub fn from_vmk_and_signing(
        vmk: Zeroizing<[u8; 32]>,
        signing_key_bytes: Zeroizing<[u8; 32]>,
        key_version: u32,
    ) -> VaultResult<Self> {
        let db_key = hkdf_derive(&vmk, b"tracevault-v1-sqlcipher-db-key")?;
        let media_key = hkdf_derive(&vmk, b"tracevault-v1-media-xchacha20")?;
        let originals_key = hkdf_derive(&vmk, b"tracevault-v1-originals-xchacha20")?;
        let audit_key = hkdf_derive(&vmk, b"tracevault-v1-audit-hmac")?;
        let backup_key = hkdf_derive(&vmk, b"tracevault-v1-backup-xchacha20")?;

        let signing = SigningKey::from_bytes(&signing_key_bytes);
        let verifying_key = signing.verifying_key();

        Ok(Self {
            vmk,
            db_key,
            media_key,
            originals_key,
            audit_key,
            backup_key,
            signing_key_bytes,
            verifying_key,
            key_version,
        })
    }

    pub fn vmk_ref(&self) -> &[u8; 32] {
        &self.vmk
    }

    /// Format DB key for SQLCipher raw key pragma: `x'<64 hex chars>'`.
    pub fn sqlcipher_pragma_key(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("x'{}'", hex::encode(&*self.db_key)))
    }

    /// Sign canonical manifest bytes using the separate Ed25519 manifest signing key.
    pub fn sign_manifest(&self, canonical_bytes: &[u8]) -> String {
        let signing = SigningKey::from_bytes(&self.signing_key_bytes);
        let sig = signing.sign(canonical_bytes);
        hex::encode(sig.to_bytes())
    }
}

pub fn verify_manifest_signature(
    public_key_hex: &str,
    canonical_bytes: &[u8],
    signature_hex: &str,
) -> VaultResult<bool> {
    let pk_bytes = hex::decode(public_key_hex)
        .map_err(|_| TraceVaultError::Integrity("Invalid manifest public key hex".into()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| TraceVaultError::Integrity("Invalid manifest public key length".into()))?;
    let verifying = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| TraceVaultError::Integrity("Malformed Ed25519 public key".into()))?;

    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| TraceVaultError::Integrity("Invalid signature hex".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| TraceVaultError::Integrity("Invalid signature length".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    Ok(verifying.verify(canonical_bytes, &sig).is_ok())
}

/// Validate master password strength before vault initialization or rotation.
pub fn validate_master_password(password: &str) -> VaultResult<()> {
    if password.len() < 12 {
        return Err(TraceVaultError::WeakPassword(
            "Master password must be at least 12 characters long.".into(),
        ));
    }
    let has_upper = password.chars().any(|c| c.is_uppercase());
    let has_lower = password.chars().any(|c| c.is_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());
    let categories = [has_upper, has_lower, has_digit, has_symbol]
        .iter()
        .filter(|&&b| b)
        .count();

    if categories < 3 {
        return Err(TraceVaultError::WeakPassword(
            "Password must include at least 3 of: uppercase, lowercase, numbers, and symbols."
                .into(),
        ));
    }
    Ok(())
}

pub fn derive_argon2id_key(
    secret: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> VaultResult<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| TraceVaultError::Crypto(format!("Invalid Argon2id params: {}", e)))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *out)
        .map_err(|e| TraceVaultError::Crypto(format!("Argon2id derivation failed: {}", e)))?;
    Ok(out)
}

pub fn hkdf_derive(ikm: &[u8; 32], info: &[u8]) -> VaultResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(b"TraceVault-HKDF-Salt-v1"), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm)
        .map_err(|_| TraceVaultError::Crypto("HKDF expansion failed".into()))?;
    Ok(okm)
}

/// Initialize a brand new vault key hierarchy.
/// Returns `(VaultKeyHeader, ActiveVaultKeys, formatted_recovery_key)`.
pub fn initialize_vault_keys(
    master_password: &str,
) -> VaultResult<(VaultKeyHeader, ActiveVaultKeys, String)> {
    validate_master_password(master_password)?;

    let mut vmk = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *vmk);

    let mut password_salt = [0u8; 32];
    OsRng.fill_bytes(&mut password_salt);

    let mut recovery_salt = [0u8; 32];
    OsRng.fill_bytes(&mut recovery_salt);

    let (recovery_raw, recovery_formatted) = recovery::generate_recovery_key();

    // Derive KEK from master password using Argon2id
    let pw_kek = derive_argon2id_key(
        master_password.as_bytes(),
        &password_salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    // Derive separate KEK from recovery key using Argon2id
    let rec_kek = derive_argon2id_key(
        &*recovery_raw,
        &recovery_salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    let wrapped_by_pw = cipher::encrypt_bytes(&pw_kek, &*vmk, b"tracevault-vmk-pw-wrap-v1")?;
    let wrapped_by_rec = cipher::encrypt_bytes(&rec_kek, &*vmk, b"tracevault-vmk-rec-wrap-v1")?;

    // Separate Ed25519 manifest signing keypair
    let mut signing_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *signing_bytes);
    let signing_key = SigningKey::from_bytes(&signing_bytes);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let sign_wrap_key = hkdf_derive(&vmk, b"tracevault-v1-manifest-sign-wrap")?;
    let wrapped_signing =
        cipher::encrypt_bytes(&sign_wrap_key, &*signing_bytes, b"tracevault-signing-key-v1")?;

    let now = chrono::Utc::now().to_rfc3339();
    let header = VaultKeyHeader {
        format_version: 1,
        key_version: 1,
        created_at: now,
        rotated_at: None,
        kdf_algorithm: "Argon2id-v19".into(),
        kdf_m_cost_kib: ARGON2_M_COST_KIB,
        kdf_t_cost: ARGON2_T_COST,
        kdf_p_cost: ARGON2_P_COST,
        password_salt_b64: B64.encode(password_salt),
        wrapped_vmk_by_password_b64: B64.encode(wrapped_by_pw),
        recovery_salt_b64: B64.encode(recovery_salt),
        wrapped_vmk_by_recovery_b64: B64.encode(wrapped_by_rec),
        wrapped_signing_key_b64: B64.encode(wrapped_signing),
        manifest_public_key_hex: public_key_hex,
        dpapi_wrapped_vmk_b64: None,
        dpapi_entropy_b64: None,
    };

    let active = ActiveVaultKeys::from_vmk_and_signing(vmk, signing_bytes, 1)?;
    Ok((header, active, recovery_formatted))
}

/// Unlock vault keys using the master password.
pub fn unlock_with_password(
    header: &VaultKeyHeader,
    master_password: &str,
) -> VaultResult<ActiveVaultKeys> {
    let salt = B64
        .decode(&header.password_salt_b64)
        .map_err(|_| TraceVaultError::Crypto("Corrupt password salt".into()))?;
    let wrapped_vmk = B64
        .decode(&header.wrapped_vmk_by_password_b64)
        .map_err(|_| TraceVaultError::Crypto("Corrupt wrapped VMK".into()))?;

    let pw_kek = derive_argon2id_key(
        master_password.as_bytes(),
        &salt,
        header.kdf_m_cost_kib,
        header.kdf_t_cost,
        header.kdf_p_cost,
    )?;

    let mut vmk_vec = cipher::decrypt_bytes(&pw_kek, &wrapped_vmk, b"tracevault-vmk-pw-wrap-v1")
        .map_err(|_| TraceVaultError::AuthenticationFailed)?;

    if vmk_vec.len() != 32 {
        vmk_vec.zeroize();
        return Err(TraceVaultError::AuthenticationFailed);
    }
    let mut vmk = Zeroizing::new([0u8; 32]);
    vmk.copy_from_slice(&vmk_vec);
    vmk_vec.zeroize();

    unwrap_signing_and_build(header, vmk)
}

/// Unlock vault keys using the recovery key and immediately set a new master password.
pub fn recover_with_recovery_key(
    header: &VaultKeyHeader,
    recovery_key_str: &str,
    new_master_password: &str,
) -> VaultResult<(VaultKeyHeader, ActiveVaultKeys)> {
    validate_master_password(new_master_password)?;
    let recovery_raw = recovery::parse_recovery_key(recovery_key_str)?;

    let salt = B64
        .decode(&header.recovery_salt_b64)
        .map_err(|_| TraceVaultError::Crypto("Corrupt recovery salt".into()))?;
    let wrapped_vmk = B64
        .decode(&header.wrapped_vmk_by_recovery_b64)
        .map_err(|_| TraceVaultError::Crypto("Corrupt recovery-wrapped VMK".into()))?;

    let rec_kek = derive_argon2id_key(
        &*recovery_raw,
        &salt,
        header.kdf_m_cost_kib,
        header.kdf_t_cost,
        header.kdf_p_cost,
    )?;

    let mut vmk_vec = cipher::decrypt_bytes(&rec_kek, &wrapped_vmk, b"tracevault-vmk-rec-wrap-v1")
        .map_err(|_| TraceVaultError::AuthenticationFailed)?;

    if vmk_vec.len() != 32 {
        vmk_vec.zeroize();
        return Err(TraceVaultError::AuthenticationFailed);
    }
    let mut vmk = Zeroizing::new([0u8; 32]);
    vmk.copy_from_slice(&vmk_vec);
    vmk_vec.zeroize();

    // Re-wrap VMK with the new master password and fresh Argon2id salt
    let mut new_pw_salt = [0u8; 32];
    OsRng.fill_bytes(&mut new_pw_salt);
    let new_pw_kek = derive_argon2id_key(
        new_master_password.as_bytes(),
        &new_pw_salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let new_wrapped_pw =
        cipher::encrypt_bytes(&new_pw_kek, &*vmk, b"tracevault-vmk-pw-wrap-v1")?;

    let mut updated = header.clone();
    updated.key_version += 1;
    updated.rotated_at = Some(chrono::Utc::now().to_rfc3339());
    updated.kdf_m_cost_kib = ARGON2_M_COST_KIB;
    updated.kdf_t_cost = ARGON2_T_COST;
    updated.kdf_p_cost = ARGON2_P_COST;
    updated.password_salt_b64 = B64.encode(new_pw_salt);
    updated.wrapped_vmk_by_password_b64 = B64.encode(new_wrapped_pw);

    let active = unwrap_signing_and_build(&updated, vmk)?;
    Ok((updated, active))
}

/// Rotate the master password (and optionally generate a fresh recovery key) while unlocked.
pub fn rotate_credentials(
    header: &VaultKeyHeader,
    active: &ActiveVaultKeys,
    new_master_password: &str,
    rotate_recovery: bool,
) -> VaultResult<(VaultKeyHeader, Option<String>)> {
    validate_master_password(new_master_password)?;
    let vmk = active.vmk_ref();

    let mut new_pw_salt = [0u8; 32];
    OsRng.fill_bytes(&mut new_pw_salt);
    let new_pw_kek = derive_argon2id_key(
        new_master_password.as_bytes(),
        &new_pw_salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let new_wrapped_pw = cipher::encrypt_bytes(&new_pw_kek, vmk, b"tracevault-vmk-pw-wrap-v1")?;

    let mut updated = header.clone();
    updated.key_version += 1;
    updated.rotated_at = Some(chrono::Utc::now().to_rfc3339());
    updated.password_salt_b64 = B64.encode(new_pw_salt);
    updated.wrapped_vmk_by_password_b64 = B64.encode(new_wrapped_pw);

    let new_recovery = if rotate_recovery {
        let (rec_raw, rec_str) = recovery::generate_recovery_key();
        let mut new_rec_salt = [0u8; 32];
        OsRng.fill_bytes(&mut new_rec_salt);
        let new_rec_kek = derive_argon2id_key(
            &*rec_raw,
            &new_rec_salt,
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;
        let new_wrapped_rec =
            cipher::encrypt_bytes(&new_rec_kek, vmk, b"tracevault-vmk-rec-wrap-v1")?;
        updated.recovery_salt_b64 = B64.encode(new_rec_salt);
        updated.wrapped_vmk_by_recovery_b64 = B64.encode(new_wrapped_rec);
        Some(rec_str)
    } else {
        None
    };

    Ok((updated, new_recovery))
}

fn unwrap_signing_and_build(
    header: &VaultKeyHeader,
    vmk: Zeroizing<[u8; 32]>,
) -> VaultResult<ActiveVaultKeys> {
    let wrapped_signing = B64
        .decode(&header.wrapped_signing_key_b64)
        .map_err(|_| TraceVaultError::Crypto("Corrupt wrapped signing key".into()))?;
    let sign_wrap_key = hkdf_derive(&vmk, b"tracevault-v1-manifest-sign-wrap")?;
    let mut sig_vec =
        cipher::decrypt_bytes(&sign_wrap_key, &wrapped_signing, b"tracevault-signing-key-v1")?;
    if sig_vec.len() != 32 {
        sig_vec.zeroize();
        return Err(TraceVaultError::Crypto("Invalid signing key size".into()));
    }
    let mut signing_bytes = Zeroizing::new([0u8; 32]);
    signing_bytes.copy_from_slice(&sig_vec);
    sig_vec.zeroize();

    ActiveVaultKeys::from_vmk_and_signing(vmk, signing_bytes, header.key_version)
}
