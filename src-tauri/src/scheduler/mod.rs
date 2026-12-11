use crate::error::{TraceVaultError, VaultResult};
use crate::integrity::audit;
use crate::crypto::ActiveVaultKeys;
use crate::models::ScheduledJobRecord;
use rusqlite::{params, Connection};
use serde_json::json;
use std::process::Command;

/// Update a scheduled job configuration in the vault database and optionally synchronize it
/// with Windows Task Scheduler (`schtasks.exe`) under the current user's account.
/// SECURITY & CONSENT:
/// - Never creates hidden persistence or modifies system security controls.
/// - Task names are clearly prefixed with `TraceVault_`.
/// - No plaintext conversation data is ever written to Task Scheduler arguments or logs.
pub fn update_scheduled_job(
    conn: &Connection,
    keys: &ActiveVaultKeys,
    job_id: &str,
    interval_hours: i64,
    enabled: bool,
    target_path: Option<&str>,
    sync_windows_scheduler: bool,
) -> VaultResult<ScheduledJobRecord> {
    if interval_hours < 1 || interval_hours > 720 {
        return Err(TraceVaultError::InvalidInput(
            "Interval must be between 1 and 720 hours.".into(),
        ));
    }

    let (name, job_type, task_name): (String, String, String) = conn
        .query_row(
            "SELECT name, job_type, windows_task_name FROM scheduled_jobs WHERE id = ?1",
            params![job_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| TraceVaultError::NotFound(format!("Scheduled job {} not found", job_id)))?;

    let schedule_expr = if interval_hours == 24 {
        "Daily (24 hours)".to_string()
    } else if interval_hours == 168 {
        "Weekly (168 hours)".to_string()
    } else {
        format!("Every {} hour(s)", interval_hours)
    };

    let next_run = if enabled {
        Some((chrono::Utc::now() + chrono::Duration::hours(interval_hours)).to_rfc3339())
    } else {
        None
    };

    let mut registered_in_os = query_windows_task_exists(&task_name);

    if sync_windows_scheduler {
        if enabled {
            register_windows_task(&task_name, job_id, interval_hours)?;
            registered_in_os = true;
        } else {
            let _ = unregister_windows_task(&task_name);
            registered_in_os = false;
        }
    }

    conn.execute(
        "UPDATE scheduled_jobs
         SET schedule_expr = ?1, interval_hours = ?2, enabled = ?3,
             registered_in_os = ?4, next_run_at = ?5, target_path = ?6
         WHERE id = ?7",
        params![
            schedule_expr,
            interval_hours,
            if enabled { 1 } else { 0 },
            if registered_in_os { 1 } else { 0 },
            next_run,
            target_path,
            job_id
        ],
    )?;

    audit::record_audit_event(
        conn,
        keys,
        "SCHEDULED_JOB_UPDATED",
        Some(job_id),
        json!({
            "task_name": task_name,
            "interval_hours": interval_hours,
            "enabled": enabled,
            "registered_in_os": registered_in_os
        }),
    )?;

    Ok(ScheduledJobRecord {
        id: job_id.to_string(),
        name,
        job_type,
        schedule_expr,
        interval_hours,
        enabled,
        windows_task_name: task_name,
        registered_in_os,
        last_run_at: None,
        last_status: None,
        next_run_at: next_run,
        target_path: target_path.map(|s| s.to_string()),
    })
}

/// Register a user-level scheduled task in Windows Task Scheduler via `schtasks.exe`.
#[cfg(target_os = "windows")]
pub fn register_windows_task(task_name: &str, job_id: &str, interval_hours: i64) -> VaultResult<()> {
    let exe_path = std::env::current_exe()
        .map_err(|e| TraceVaultError::Scheduler(format!("Cannot resolve executable path: {}", e)))?;
    let task_run = format!("\"{}\" --run-scheduled-job {}", exe_path.display(), job_id);

    let (sched_type, modifier) = if interval_hours >= 168 {
        ("WEEKLY", "1".to_string())
    } else if interval_hours >= 24 {
        ("DAILY", (interval_hours / 24).max(1).to_string())
    } else {
        ("HOURLY", interval_hours.max(1).to_string())
    };

    let output = Command::new("schtasks.exe")
        .args([
            "/Create",
            "/F",
            "/SC",
            sched_type,
            "/MO",
            &modifier,
            "/TN",
            task_name,
            "/TR",
            &task_run,
        ])
        .output()
        .map_err(|e| TraceVaultError::Scheduler(format!("Failed to invoke schtasks.exe: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TraceVaultError::Scheduler(format!(
            "Windows Task Scheduler rejected task registration: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn register_windows_task(_task_name: &str, _job_id: &str, _interval_hours: i64) -> VaultResult<()> {
    Err(TraceVaultError::Scheduler(
        "Windows Task Scheduler is only available on Windows".into(),
    ))
}

#[cfg(target_os = "windows")]
pub fn unregister_windows_task(task_name: &str) -> VaultResult<()> {
    let output = Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", task_name])
        .output()
        .map_err(|e| TraceVaultError::Scheduler(format!("Failed to invoke schtasks.exe: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TraceVaultError::Scheduler(format!(
            "Failed to delete Windows scheduled task: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn unregister_windows_task(_task_name: &str) -> VaultResult<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn query_windows_task_exists(task_name: &str) -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
pub fn query_windows_task_exists(_task_name: &str) -> bool {
    false
}
