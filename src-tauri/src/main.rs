#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tracevault_lib::{
    backup,
    crypto::{self, dpapi, ActiveVaultKeys, VaultKeyHeader},
    db, import, integrity,
    storage::VaultPaths,
};
use zeroize::Zeroizing;

fn main() {
    // Support headless scheduled execution invoked by Windows Task Scheduler:
    // `tracevault.exe --run-scheduled-job <job_id>`
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--run-scheduled-job" {
        let job_id = &args[2];
        if let Err(err) = run_headless_scheduled_job(job_id) {
            // Never log secrets or message plaintext — only sanitized status codes
            eprintln!("TraceVault scheduled job '{}' did not complete: {}", job_id, err);
            std::process::exit(1);
        }
        return;
    }

    tracevault_lib::run();
}

fn run_headless_scheduled_job(job_id: &str) -> Result<(), String> {
    let paths = VaultPaths::new(VaultPaths::default_root());
    if !paths.is_initialized() {
        return Err("Vault not initialized".into());
    }
    let header_str = std::fs::read_to_string(paths.key_header_path())
        .map_err(|_| "Cannot read vault key header".to_string())?;
    let header: VaultKeyHeader =
        serde_json::from_str(&header_str).map_err(|_| "Corrupt key header".to_string())?;

    // Headless execution requires the user to have explicitly opted into Windows DPAPI key wrapping
    let (wrapped_b64, entropy_b64) = match (&header.dpapi_wrapped_vmk_b64, &header.dpapi_entropy_b64) {
        (Some(w), Some(e)) => (w, e),
        _ => {
            return Err(
                "Headless scheduled job skipped: optional Windows DPAPI unlock is not enabled in Security Settings."
                    .into(),
            );
        }
    };

    let wrapped = B64.decode(wrapped_b64).map_err(|_| "Corrupt DPAPI blob".to_string())?;
    let entropy = B64.decode(entropy_b64).map_err(|_| "Corrupt DPAPI entropy".to_string())?;
    let vmk_vec = dpapi::dpapi_unprotect(&wrapped, &entropy).map_err(|e| e.to_string())?;
    if vmk_vec.len() != 32 {
        return Err("Invalid DPAPI unwrapped key length".into());
    }
    let mut vmk = Zeroizing::new([0u8; 32]);
    vmk.copy_from_slice(&vmk_vec);

    let wrapped_signing = B64
        .decode(&header.wrapped_signing_key_b64)
        .map_err(|_| "Corrupt signing key".to_string())?;
    let sign_wrap = crypto::hkdf_derive(&vmk, b"tracevault-v1-manifest-sign-wrap")
        .map_err(|e| e.to_string())?;
    let sig_vec = crypto::cipher::decrypt_bytes(
        &sign_wrap,
        &wrapped_signing,
        b"tracevault-signing-key-v1",
    )
    .map_err(|e| e.to_string())?;
    let mut signing = Zeroizing::new([0u8; 32]);
    signing.copy_from_slice(&sig_vec);

    let keys = ActiveVaultKeys::from_vmk_and_signing(vmk, signing, header.key_version)
        .map_err(|e| e.to_string())?;
    let mut conn = db::open_encrypted_db(&paths.db_path(), &keys).map_err(|e| e.to_string())?;

    let now = chrono::Utc::now().to_rfc3339();
    let status = match job_id {
        "job-inbox-import" => {
            let jobs = import::scan_and_import_inbox(&mut conn, &paths, &keys)
                .map_err(|e| e.to_string())?;
            format!("ok ({} archive(s) imported)", jobs.len())
        }
        "job-integrity-full" => {
            let rep = integrity::verify_vault_integrity(&conn, &paths, &header, &keys)
                .map_err(|e| e.to_string())?;
            format!("integrity: {}", rep.overall_status)
        }
        "job-backup-verify" => {
            let bkp = backup::create_encrypted_backup(&conn, &paths, &keys, "incremental", None)
                .map_err(|e| e.to_string())?;
            format!("backup: {}", bkp.status)
        }
        "job-external-backup" => {
            let target: Option<String> = conn
                .query_row(
                    "SELECT target_path FROM scheduled_jobs WHERE id = 'job-external-backup'",
                    [],
                    |r| r.get(0),
                )
                .ok()
                .flatten();
            if let Some(ref p) = target {
                let path = std::path::Path::new(p);
                if path.exists() {
                    let bkp = backup::create_encrypted_backup(
                        &conn,
                        &paths,
                        &keys,
                        "incremental",
                        Some(path),
                    )
                    .map_err(|e| e.to_string())?;
                    format!("external backup: {}", bkp.status)
                } else {
                    "skipped (external drive not mounted)".to_string()
                }
            } else {
                "skipped (no external target configured)".to_string()
            }
        }
        _ => return Err(format!("Unknown scheduled job ID: {}", job_id)),
    };

    let _ = conn.execute(
        "UPDATE scheduled_jobs SET last_run_at = ?1, last_status = ?2 WHERE id = ?3",
        rusqlite::params![now, status, job_id],
    );

    Ok(())
}
