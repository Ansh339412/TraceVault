import React, { useState } from 'react';
import { ShieldCheck, ShieldAlert, Play, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { IntegrityVerificationReport } from '@/types/vault';

export const IntegrityCenterPage: React.FC = () => {
  const { timezone } = useVault();
  const [report, setReport] = useState<IntegrityVerificationReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runVerification = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await vaultApi.runIntegrityVerification();
      setReport(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Integrity Verification Center"
      subtitle="Cryptographic SHA-256 verification of encrypted originals, media attachments, Ed25519 manifests, and HMAC audit chains"
      actions={
        <button
          type="button"
          disabled={busy}
          onClick={() => void runVerification()}
          className="tv-btn-primary inline-flex items-center gap-1.5 text-xs py-1.5 px-3.5"
        >
          <Play size={13} />
          {busy ? 'Verifying Archive...' : 'Run Full Verification'}
        </button>
      }
    >
      <div className="mb-5 p-4 rounded-md bg-[#121824] border border-[#232c3b] text-xs text-[#93a1b5] flex items-start gap-2.5">
        <Info size={16} className="text-blue-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-[#e6ebf2]">Evidentiary Scope Notice:</strong> SHA-256 digests and
          Ed25519 manifest signatures verify consistency with the archived copy stored in TraceVault.
          They do not prove the real-world authenticity of the original external conversation.
        </p>
      </div>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {error}
        </div>
      )}

      {!report ? (
        <div className="tv-panel p-10 text-center space-y-4">
          <div className="w-12 h-12 rounded-lg bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-blue-400 mx-auto">
            <ShieldCheck size={24} />
          </div>
          <div className="text-sm font-semibold text-[#e6ebf2]">
            Ready to Verify Vault Cryptographic Integrity
          </div>
          <p className="text-xs text-[#93a1b5] max-w-lg mx-auto">
            Click &ldquo;Run Full Verification&rdquo; to stream-decrypt and hash every archived
            original export and media attachment, validate the Ed25519 manifest signature, and
            recompute the entire HMAC-SHA256 audit log chain.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void runVerification()}
            className="tv-btn-primary inline-flex items-center gap-2"
          >
            <Play size={14} /> Run Full Verification Now
          </button>
        </div>
      ) : (
        <div className="space-y-5">
          <div
            className={`p-5 rounded-lg border flex flex-wrap items-center justify-between gap-4 ${
              report.overall_status === 'passed'
                ? 'bg-emerald-500/10 border-emerald-500/30'
                : 'bg-red-500/10 border-red-500/30'
            }`}
          >
            <div className="flex items-center gap-3">
              {report.overall_status === 'passed' ? (
                <CheckCircle2 size={24} className="text-emerald-400" />
              ) : (
                <ShieldAlert size={24} className="text-red-400" />
              )}
              <div>
                <div className="text-sm font-semibold text-[#e6ebf2]">
                  {report.overall_status === 'passed'
                    ? 'Integrity Verification Passed'
                    : 'Integrity Issues Detected'}
                </div>
                <div className="text-xs font-mono-code text-[#93a1b5]">
                  Manifest: {report.manifest_id} · Checked at{' '}
                  {formatTimestamp(report.verified_at, timezone)}
                </div>
              </div>
            </div>
            <StatusBadge
              label={report.overall_status.toUpperCase()}
              tone={report.overall_status === 'passed' ? 'green' : 'red'}
            />
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5 text-xs">
            <div className="tv-panel p-4">
              <div className="text-[#64748b] mb-1">Files Verified</div>
              <div className="text-lg font-mono-code font-semibold text-[#e6ebf2]">
                {report.valid_items} / {report.total_items_checked}
              </div>
            </div>
            <div className="tv-panel p-4">
              <div className="text-[#64748b] mb-1">Ed25519 Manifest Signature</div>
              <StatusBadge
                label={report.manifest_signature_valid ? 'VALID' : 'INVALID'}
                tone={report.manifest_signature_valid ? 'green' : 'red'}
              />
            </div>
            <div className="tv-panel p-4">
              <div className="text-[#64748b] mb-1">Audit Chain ({report.audit_events_checked} events)</div>
              <StatusBadge
                label={report.audit_chain_valid ? 'INTACT' : 'BROKEN'}
                tone={report.audit_chain_valid ? 'green' : 'red'}
              />
            </div>
            <div className="tv-panel p-4">
              <div className="text-[#64748b] mb-1">Omitted/Missing Export Media</div>
              <div className="text-lg font-mono-code font-semibold text-amber-300">
                {report.missing_attachments_count}
              </div>
            </div>
          </div>

          {(report.missing_files.length > 0 || report.modified_files.length > 0) && (
            <div className="tv-panel p-5 space-y-3">
              <div className="text-xs font-semibold text-red-300 flex items-center gap-2">
                <AlertTriangle size={15} /> Detected File Anomalies
              </div>
              {[...report.missing_files, ...report.modified_files].map((issue, idx) => (
                <div
                  key={idx}
                  className="p-3 rounded bg-red-500/8 border border-red-500/25 text-xs space-y-1"
                >
                  <div className="font-semibold text-red-200">
                    [{issue.item_type}] {issue.label} ({issue.object_id})
                  </div>
                  <div className="text-red-300/90">{issue.reason}</div>
                  <div className="font-mono-code text-[11px] text-[#93a1b5]">
                    Expected: {formatShortHash(issue.expected_sha256, 12)} · Actual:{' '}
                    {formatShortHash(issue.actual_sha256, 12)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </AppShell>
  );
};
