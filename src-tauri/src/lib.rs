pub mod backup;
pub mod commands;
pub mod crypto;
pub mod db;
pub mod error;
pub mod import;
pub mod integrity;
pub mod models;
pub mod parsers;
pub mod report;
pub mod scheduler;
pub mod storage;

use commands::AppState;
use storage::VaultPaths;
use tauri::Manager;

pub fn run() {
    let vault_root = VaultPaths::default_root();
    let app_state = AppState::new(vault_root);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::initialize_vault,
            commands::unlock_vault,
            commands::recover_vault,
            commands::lock_vault,
            commands::rotate_vault_credentials,
            commands::update_security_settings,
            commands::get_dashboard_stats,
            commands::list_contacts,
            commands::link_contacts,
            commands::unlink_contact,
            commands::list_conversations,
            commands::get_conversation_messages,
            commands::get_timeline,
            commands::search_messages,
            commands::list_media,
            commands::get_decrypted_media_preview,
            commands::import_export_path,
            commands::scan_import_inbox,
            commands::list_import_jobs,
            commands::list_import_errors,
            commands::list_scheduled_jobs,
            commands::update_scheduled_job,
            commands::run_integrity_verification,
            commands::create_encrypted_backup,
            commands::list_backup_jobs,
            commands::test_backup_restore,
            commands::generate_evidence_report,
            commands::list_audit_events,
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                // Secure shutdown: lock vault and zeroize in-memory keys before exit
                let state = window.state::<AppState>();
                state.lock_and_zeroize();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running TraceVault application");
}
