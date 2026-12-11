import { invoke } from '@tauri-apps/api/core';
import { open, save } from '@tauri-apps/plugin-dialog';
import type {
  AttachmentRecord,
  AuditEventRecord,
  BackupJobRecord,
  BackupRestoreTestResult,
  ContactRecord,
  ConversationSummary,
  DashboardStats,
  EvidenceReportResult,
  ImportErrorRecord,
  ImportJobRecord,
  IntegrityVerificationReport,
  MessageRecord,
  ScheduledJobRecord,
  SearchQuery,
  SearchResultItem,
  VaultInitResult,
  VaultStatus,
} from '@/types/vault';

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean((window as unknown as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__?.invoke)
  );
}

function safeInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    return Promise.reject(
      new Error(
        'TraceVault encrypted backend is only available inside the native TraceVault desktop window (not in a regular browser tab at localhost:1420). Please switch to the open TraceVault desktop window on your taskbar.'
      )
    );
  }
  return invoke<T>(cmd, args);
}

export const vaultApi = {
  getVaultStatus: () => safeInvoke<VaultStatus>('get_vault_status'),
  initializeVault: (masterPassword: string) =>
    safeInvoke<VaultInitResult>('initialize_vault', { masterPassword }),
  unlockVault: (masterPassword: string) =>
    safeInvoke<VaultStatus>('unlock_vault', { masterPassword }),
  recoverVault: (recoveryKey: string, newMasterPassword: string) =>
    safeInvoke<VaultStatus>('recover_vault', { recoveryKey, newMasterPassword }),
  lockVault: () => safeInvoke<void>('lock_vault'),
  rotateVaultCredentials: (
    currentPassword: string,
    newPassword: string,
    rotateRecoveryKey: boolean
  ) =>
    safeInvoke<string | null>('rotate_vault_credentials', {
      currentPassword,
      newPassword,
      rotateRecoveryKey,
    }),
  updateSecuritySettings: (autoLockMinutes: number, enableDpapi: boolean) =>
    safeInvoke<VaultStatus>('update_security_settings', {
      autoLockMinutes,
      enableDpapi,
    }),

  getDashboardStats: () => safeInvoke<DashboardStats>('get_dashboard_stats'),
  listContacts: (platform?: string) =>
    safeInvoke<ContactRecord[]>('list_contacts', { platform: platform ?? null }),
  linkContacts: (contactIdA: string, contactIdB: string) =>
    safeInvoke<string>('link_contacts', { contactIdA, contactIdB }),
  unlinkContact: (contactId: string) =>
    safeInvoke<void>('unlink_contact', { contactId }),

  listConversations: (platform?: string) =>
    safeInvoke<ConversationSummary[]>('list_conversations', { platform: platform ?? null }),
  getConversationMessages: (conversationId: string, limit = 500, offset = 0) =>
    safeInvoke<MessageRecord[]>('get_conversation_messages', {
      conversationId,
      limit,
      offset,
    }),
  getTimeline: (platform?: string, contactId?: string, limit = 200, offset = 0) =>
    safeInvoke<MessageRecord[]>('get_timeline', {
      platform: platform ?? null,
      contactId: contactId ?? null,
      limit,
      offset,
    }),
  searchMessages: (query: SearchQuery) =>
    safeInvoke<SearchResultItem[]>('search_messages', { query }),

  listMedia: (platform?: string, mediaType?: string, search?: string, limit = 200, offset = 0) =>
    safeInvoke<AttachmentRecord[]>('list_media', {
      platform: platform ?? null,
      mediaType: mediaType ?? null,
      search: search ?? null,
      limit,
      offset,
    }),
  getDecryptedMediaPreview: (attachmentId: string) =>
    safeInvoke<string>('get_decrypted_media_preview', { attachmentId }),

  importExportPath: (sourcePath: string, platform: string) =>
    safeInvoke<ImportJobRecord>('import_export_path', { sourcePath, platform }),
  scanImportInbox: () => safeInvoke<ImportJobRecord[]>('scan_import_inbox'),
  listImportJobs: () => safeInvoke<ImportJobRecord[]>('list_import_jobs'),
  listImportErrors: (jobId: string) =>
    safeInvoke<ImportErrorRecord[]>('list_import_errors', { jobId }),

  listScheduledJobs: () => safeInvoke<ScheduledJobRecord[]>('list_scheduled_jobs'),
  updateScheduledJob: (
    jobId: string,
    intervalHours: number,
    enabled: boolean,
    targetPath: string | null,
    syncWindowsScheduler: boolean
  ) =>
    safeInvoke<ScheduledJobRecord>('update_scheduled_job', {
      jobId,
      intervalHours,
      enabled,
      targetPath,
      syncWindowsScheduler,
    }),

  runIntegrityVerification: () =>
    safeInvoke<IntegrityVerificationReport>('run_integrity_verification'),

  createEncryptedBackup: (backupType: 'full' | 'incremental', destinationRoot: string | null) =>
    safeInvoke<BackupJobRecord>('create_encrypted_backup', {
      backupType,
      destinationRoot,
    }),
  listBackupJobs: () => safeInvoke<BackupJobRecord[]>('list_backup_jobs'),
  testBackupRestore: (backupId: string) =>
    safeInvoke<BackupRestoreTestResult>('test_backup_restore', { backupId }),

  generateEvidenceReport: (conversationId: string, outputPath: string | null) =>
    safeInvoke<EvidenceReportResult>('generate_evidence_report', {
      conversationId,
      outputPath,
    }),

  listAuditEvents: (limit = 200, offset = 0) =>
    safeInvoke<AuditEventRecord[]>('list_audit_events', { limit, offset }),

  pickImportFile: async (): Promise<string | null> => {
    const res = await open({
      multiple: false,
      directory: false,
      filters: [
        {
          name: 'Official Exports',
          extensions: ['zip', 'txt', 'json', 'html', 'htm'],
        },
      ],
    });
    return typeof res === 'string' ? res : null;
  },

  pickDirectory: async (title = 'Select Folder'): Promise<string | null> => {
    const res = await open({
      multiple: false,
      directory: true,
      title,
    });
    return typeof res === 'string' ? res : null;
  },

  pickSavePdfPath: async (defaultName: string): Promise<string | null> => {
    const res = await save({
      defaultPath: defaultName,
      filters: [{ name: 'PDF Evidence Report', extensions: ['pdf'] }],
    });
    return res ?? null;
  },
};
