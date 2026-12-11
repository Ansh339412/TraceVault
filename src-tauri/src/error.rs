use thiserror::Error;

/// Unified TraceVault error type.
/// SECURITY INVARIANT: Error messages must NEVER include passwords, recovery keys,
/// raw encryption keys, or private conversation/attachment contents.
#[derive(Debug, Error)]
pub enum TraceVaultError {
    #[error("Vault is not initialized")]
    VaultNotInitialized,

    #[error("Vault is already initialized")]
    VaultAlreadyInitialized,

    #[error("Vault is locked. Unlock the vault to perform this operation.")]
    VaultLocked,

    #[error("Authentication failed. Invalid credentials.")]
    AuthenticationFailed,

    #[error("Too many failed authentication attempts. Locked out until epoch {0}.")]
    AuthLockedOut(i64),

    #[error("Password does not meet security requirements: {0}")]
    WeakPassword(String),

    #[error("Invalid recovery key format or checksum.")]
    InvalidRecoveryKey,

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("Database error: {0}")]
    Database(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Unsafe archive rejected: {0}")]
    UnsafeArchive(String),

    #[error("Import error: {0}")]
    Import(String),

    #[error("Parser error: {0}")]
    Parser(String),

    #[error("Integrity verification error: {0}")]
    Integrity(String),

    #[error("Backup error: {0}")]
    Backup(String),

    #[error("Scheduler error: {0}")]
    Scheduler(String),

    #[error("Report generation error: {0}")]
    Report(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for TraceVaultError {
    fn from(err: rusqlite::Error) -> Self {
        TraceVaultError::Database(err.to_string())
    }
}

impl From<serde_json::Error> for TraceVaultError {
    fn from(err: serde_json::Error) -> Self {
        TraceVaultError::Storage(format!("Serialization error: {}", err))
    }
}

impl From<TraceVaultError> for String {
    fn from(err: TraceVaultError) -> Self {
        err.to_string()
    }
}

pub type VaultResult<T> = Result<T, TraceVaultError>;
