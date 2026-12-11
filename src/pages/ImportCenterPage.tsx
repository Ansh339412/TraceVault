import React, { useEffect, useState } from 'react';
import { Upload, FolderOpen, RefreshCw, AlertTriangle, CheckCircle2, FileArchive } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { ImportErrorRecord, ImportJobRecord } from '@/types/vault';

export const ImportCenterPage: React.FC = () => {
  const { timezone } = useVault();
  const [sourcePath, setSourcePath] = useState('');
  const [platform, setPlatform] = useState<'auto' | 'whatsapp' | 'instagram'>('auto');
  const [jobs, setJobs] = useState<ImportJobRecord[]>([]);
  const [selectedErrors, setSelectedErrors] = useState<ImportErrorRecord[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadJobs = async () => {
    const list = await vaultApi.listImportJobs();
    setJobs(list);
  };

  useEffect(() => {
    void loadJobs();
  }, []);

  const handleBrowseFile = async () => {
    const p = await vaultApi.pickImportFile();
    if (p) setSourcePath(p);
  };

  const handleBrowseFolder = async () => {
    const p = await vaultApi.pickDirectory('Select Export Folder');
    if (p) setSourcePath(p);
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourcePath.trim()) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await vaultApi.importExportPath(sourcePath.trim(), platform);
      setMessage(res.summary ?? 'Import completed.');
      setSourcePath('');
      await loadJobs();
    } catch (err) {
      setError(String(err));
      await loadJobs();
    } finally {
      setBusy(false);
    }
  };

  const handleScanInbox = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const imported = await vaultApi.scanImportInbox();
      setMessage(`Inbox scan complete: ${imported.length} new archive(s) imported.`);
      await loadJobs();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const inspectErrors = async (jobId: string) => {
    setSelectedJobId(jobId);
    const errs = await vaultApi.listImportErrors(jobId);
    setSelectedErrors(errs);
  };

  return (
    <AppShell
      title="Import Center"
      subtitle="Import official WhatsApp (.txt/.zip) and Instagram (JSON/HTML/ZIP) exports with atomic transactions & byte-for-byte original archival"
      actions={
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleScanInbox()}
          className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
        >
          <RefreshCw size={13} />
          Scan Import_Inbox Now
        </button>
      }
    >
      <form onSubmit={handleImport} className="tv-panel p-5 mb-6 space-y-4">
        <div className="text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
          Import Official Export Archive or Folder
        </div>

        <div className="flex flex-wrap gap-2.5">
          <input
            type="text"
            value={sourcePath}
            onChange={(e) => setSourcePath(e.target.value)}
            placeholder="Path to WhatsApp .txt / .zip or Instagram export .zip / folder..."
            className="tv-input flex-1 min-w-[280px]"
            required
          />
          <button
            type="button"
            onClick={() => void handleBrowseFile()}
            className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs"
          >
            <FileArchive size={14} /> Browse File
          </button>
          <button
            type="button"
            onClick={() => void handleBrowseFolder()}
            className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs"
          >
            <FolderOpen size={14} /> Browse Folder
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs">
            <span className="text-[#93a1b5]">Platform Detection:</span>
            <select
              value={platform}
              onChange={(e) => setPlatform(e.target.value as 'auto' | 'whatsapp' | 'instagram')}
              className="tv-input text-xs"
            >
              <option value="auto">Auto-Detect (Recommended)</option>
              <option value="whatsapp">WhatsApp Export</option>
              <option value="instagram">Instagram Export</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={busy || !sourcePath.trim()}
            className="tv-btn-primary inline-flex items-center gap-2"
          >
            <Upload size={15} />
            {busy ? 'Importing & Encrypting...' : 'Verify, Encrypt & Import'}
          </button>
        </div>

        <div className="text-[11px] text-[#64748b] pt-2 border-t border-[#1b2230]">
          Safety controls active: ZIP-bomb limits (2 GiB / 100:1 ratio), path-traversal rejection,
          deterministic duplicate skipping, byte-for-byte encrypted preservation of originals, and
          Ed25519 manifest signing.
        </div>
      </form>

      {message && (
        <div className="mb-4 p-3.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 size={15} /> {message}
        </div>
      )}
      {error && (
        <div className="mb-4 p-3.5 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle size={15} /> {error}
        </div>
      )}

      <div className="tv-panel overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1e2636] text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
          Import History ({jobs.length})
        </div>
        {jobs.length === 0 ? (
          <div className="p-8 text-center text-xs text-[#64748b]">No imports recorded yet.</div>
        ) : (
          <div className="divide-y divide-[#1b2230]">
            {jobs.map((j) => (
              <div key={j.id} className="p-4 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      label={j.status}
                      tone={
                        j.status === 'completed'
                          ? 'green'
                          : j.status === 'completed_with_warnings'
                          ? 'amber'
                          : j.status === 'failed'
                          ? 'red'
                          : 'blue'
                      }
                    />
                    <StatusBadge label={j.platform} tone="blue" />
                    <span className="font-mono-code text-[#e6ebf2] break-all">{j.source_path}</span>
                  </div>
                  <span className="font-mono-code text-[11px] text-[#64748b]">
                    {formatTimestamp(j.started_at, timezone)}
                  </span>
                </div>
                {j.summary && <div className="text-[#93a1b5]">{j.summary}</div>}
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono-code text-[#64748b]">
                  <span>
                    Msgs: +{j.messages_imported} (Dup skipped: {j.messages_skipped_duplicate}) ·
                    Media: {j.attachments_imported} (Missing: {j.attachments_missing}) · SHA-256:{' '}
                    {formatShortHash(j.original_sha256, 10)}
                  </span>
                  {j.errors_count > 0 && (
                    <button
                      type="button"
                      onClick={() => void inspectErrors(j.id)}
                      className="text-amber-400 hover:underline cursor-pointer"
                    >
                      View {j.errors_count} Warning(s)/Error(s)
                    </button>
                  )}
                </div>
                {selectedJobId === j.id && selectedErrors.length > 0 && (
                  <div className="mt-2 p-3 rounded bg-[#0c1017] border border-[#232c3b] space-y-1">
                    {selectedErrors.map((er) => (
                      <div key={er.id} className="text-[11px] text-amber-200">
                        [{er.severity.toUpperCase()}] {er.location ? `${er.location}: ` : ''}
                        {er.message}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
};
