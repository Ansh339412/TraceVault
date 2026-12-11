import React, { useEffect, useState } from 'react';
import { HardDriveDownload, FolderOpen, CheckCircle2, ShieldCheck, AlertTriangle } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatBytes, formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { BackupJobRecord, BackupRestoreTestResult } from '@/types/vault';

export const BackupManagerPage: React.FC = () => {
  const { timezone } = useVault();
  const [backups, setBackups] = useState<BackupJobRecord[]>([]);
  const [backupType, setBackupType] = useState<'full' | 'incremental'>('full');
  const [destination, setDestination] = useState('');
  const [busy, setBusy] = useState(false);
  const [restoreResult, setRestoreResult] = useState<BackupRestoreTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    const list = await vaultApi.listBackupJobs();
    setBackups(list);
  };

  useEffect(() => {
    void load();
  }, []);

  const pickDest = async () => {
    const dir = await vaultApi.pickDirectory('Select External Drive or Backup Folder');
    if (dir) setDestination(dir);
  };

  const handleCreateBackup = async () => {
    setBusy(true);
    setError(null);
    setRestoreResult(null);
    try {
      await vaultApi.createEncryptedBackup(backupType, destination.trim() || null);
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreTest = async (backupId: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await vaultApi.testBackupRestore(backupId);
      setRestoreResult(res);
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Encrypted Backup Manager"
      subtitle="Full & incremental encrypted backups with mandatory SHA-256 verification and non-destructive restore testing"
    >
      <div className="tv-panel p-5 mb-6 space-y-4">
        <div className="text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
          Create New Verified Encrypted Backup
        </div>
        <div className="flex flex-wrap gap-2.5">
          <select
            value={backupType}
            onChange={(e) => setBackupType(e.target.value as 'full' | 'incremental')}
            className="tv-input text-xs"
          >
            <option value="full">Full Encrypted Backup</option>
            <option value="incremental">Incremental Encrypted Backup</option>
          </select>
          <input
            type="text"
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            placeholder="Leave blank for default Encrypted_Backups/ or select external drive..."
            className="tv-input flex-1 min-w-[260px]"
          />
          <button
            type="button"
            onClick={() => void pickDest()}
            className="tv-btn-secondary text-xs inline-flex items-center gap-1.5"
          >
            <FolderOpen size={14} /> Choose Drive
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleCreateBackup()}
            className="tv-btn-primary text-xs inline-flex items-center gap-1.5"
          >
            <HardDriveDownload size={14} />
            {busy ? 'Creating & Verifying...' : 'Run Encrypted Backup'}
          </button>
        </div>
        <div className="text-[11px] text-[#64748b]">
          Every backup is written to a fresh timestamped folder, SHA-256 verified file-by-file, and
          signed with your Ed25519 manifest key before being marked verified. Existing backups and
          source evidence are never overwritten or deleted automatically.
        </div>
      </div>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle size={15} /> {error}
        </div>
      )}

      {restoreResult && (
        <div
          className={`mb-5 p-4 rounded border text-xs space-y-1 ${
            restoreResult.passed
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              : 'bg-red-500/10 border-red-500/30 text-red-200'
          }`}
        >
          <div className="font-semibold flex items-center gap-2">
            {restoreResult.passed ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
            Restore Recovery Test Result ({restoreResult.backup_id})
          </div>
          <div>{restoreResult.details}</div>
        </div>
      )}

      <div className="tv-panel overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1e2636] text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
          Backup History ({backups.length})
        </div>
        {backups.length === 0 ? (
          <div className="p-8 text-center text-xs text-[#64748b]">
            No encrypted backups created yet.
          </div>
        ) : (
          <div className="divide-y divide-[#1b2230]">
            {backups.map((b) => (
              <div key={b.id} className="p-4 text-xs flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      label={b.status}
                      tone={b.status === 'verified' ? 'green' : b.status === 'failed' ? 'red' : 'amber'}
                    />
                    <StatusBadge label={b.backup_type} tone="blue" />
                    <span className="font-mono-code text-[#e6ebf2] break-all">
                      {b.destination_path}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono-code text-[#64748b]">
                    {b.file_count} files · {formatBytes(b.size_bytes)} · Manifest SHA-256:{' '}
                    {formatShortHash(b.manifest_sha256, 10)} · Created:{' '}
                    {formatTimestamp(b.created_at, timezone)}
                  </div>
                  {b.restore_tested_at && (
                    <div className="text-[11px] text-emerald-300">
                      Last Restore Test Passed: {formatTimestamp(b.restore_tested_at, timezone)}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRestoreTest(b.id)}
                  className="tv-btn-secondary text-xs py-1.5 px-3 inline-flex items-center gap-1.5 shrink-0"
                >
                  <ShieldCheck size={14} className="text-blue-400" />
                  Test Restore
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
};
