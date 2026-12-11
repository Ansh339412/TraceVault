import React, { useEffect, useState } from 'react';
import { FileText, CheckCircle2, AlertTriangle, Info } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { ConversationSummary, EvidenceReportResult } from '@/types/vault';

export const EvidenceReportPage: React.FC = () => {
  const { selectedConversationId, timezone } = useVault();
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [convId, setConvId] = useState(selectedConversationId ?? '');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EvidenceReportResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    vaultApi.listConversations().then((list) => {
      setConversations(list);
      if (!convId && list.length > 0) setConvId(list[0].id);
    });
  }, []);

  const handleGenerate = async () => {
    if (!convId) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const savePath = await vaultApi.pickSavePdfPath(`TraceVault_Evidence_${convId}.pdf`);
      const res = await vaultApi.generateEvidenceReport(convId, savePath);
      setResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Evidence Report Generator"
      subtitle="Generate structured PDF conversation reports with SHA-256 source fingerprints, integrity status, and provenance statements"
    >
      <div className="mb-5 p-4 rounded-md bg-amber-500/8 border border-amber-500/25 text-xs text-amber-200 flex items-start gap-2.5">
        <Info size={16} className="text-amber-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          Generated PDF reports include full timestamps, participant identifiers, attachment
          fingerprints, and a formal provenance & limitations statement. A generated PDF is a local
          derivative report and is never described as an independently authenticated platform record.
          Original exports remain preserved separately in encrypted storage.
        </p>
      </div>

      <div className="tv-panel p-6 space-y-4 max-w-2xl">
        <div>
          <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
            Select Archived Conversation
          </label>
          <select
            value={convId}
            onChange={(e) => setConvId(e.target.value)}
            className="tv-input w-full"
          >
            {conversations.length === 0 && <option value="">No conversations archived</option>}
            {conversations.map((c) => (
              <option key={c.id} value={c.id}>
                [{c.platform.toUpperCase()}] {c.title} ({c.message_count} messages)
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          disabled={busy || !convId}
          onClick={() => void handleGenerate()}
          className="tv-btn-primary inline-flex items-center gap-2"
        >
          <FileText size={15} />
          {busy ? 'Verifying Integrity & Rendering PDF...' : 'Generate PDF Evidence Report'}
        </button>

        {error && (
          <div className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-200 flex items-center gap-2">
            <AlertTriangle size={15} /> {error}
          </div>
        )}

        {result && (
          <div className="p-4 rounded bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 space-y-1.5">
            <div className="font-semibold flex items-center gap-2">
              <CheckCircle2 size={15} /> PDF Evidence Report Generated Successfully
            </div>
            <div className="font-mono-code text-[11px] break-all">Output: {result.output_path}</div>
            <div className="font-mono-code text-[11px] break-all">
              Report SHA-256: {result.report_sha256}
            </div>
            <div className="text-[11px]">
              Messages: {result.message_count} · Attachments Referenced: {result.attachment_count} ·
              Vault Integrity: {result.integrity_status.toUpperCase()} · Generated:{' '}
              {formatTimestamp(result.generated_at, timezone)}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
};
