import React, { useEffect, useState } from 'react';
import { ScrollText, RefreshCw } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { AuditEventRecord } from '@/types/vault';

export const AuditLogPage: React.FC = () => {
  const { timezone } = useVault();
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const list = await vaultApi.listAuditEvents(250, 0);
      setEvents(list);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <AppShell
      title="Application Audit Log"
      subtitle="Cryptographically hash-chained HMAC-SHA256 operational audit trail (strictly zero secrets or plaintext content)"
      actions={
        <button
          type="button"
          onClick={() => void load()}
          className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
        >
          <RefreshCw size={13} /> Refresh
        </button>
      }
    >
      {loading ? (
        <div className="text-xs text-[#93a1b5] py-12 text-center">Loading audit chain...</div>
      ) : events.length === 0 ? (
        <div className="tv-panel p-8 text-center text-xs text-[#64748b]">No audit events yet.</div>
      ) : (
        <div className="tv-panel overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1e2636] text-[11px] uppercase tracking-wider text-[#64748b] bg-[#0f141c]">
                <th className="py-2.5 px-3">Seq</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Object ID</th>
                <th className="py-2.5 px-3">Chain Hash (Prev → Current)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b2230] text-xs">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#141a24]">
                  <td className="py-2.5 px-3 font-mono-code text-[#93a1b5]">#{ev.seq_num}</td>
                  <td className="py-2.5 px-3">
                    <div className="flex items-center gap-1.5">
                      <ScrollText size={12} className="text-blue-400" />
                      <StatusBadge label={ev.event_type} tone="blue" />
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono-code text-[#93a1b5]">
                    {formatTimestamp(ev.created_at, timezone)}
                  </td>
                  <td className="py-2.5 px-3 font-mono-code text-[#64748b]">
                    {ev.object_id ?? '—'}
                  </td>
                  <td className="py-2.5 px-3 font-mono-code text-[11px] text-[#64748b]">
                    {formatShortHash(ev.prev_hash, 6)} →{' '}
                    <span className="text-[#e6ebf2]">{formatShortHash(ev.event_hash, 8)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AppShell>
  );
};
