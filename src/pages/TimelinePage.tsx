import React, { useEffect, useState } from 'react';
import { Clock, ExternalLink, Paperclip } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { EmptyState } from '@/components/EmptyState';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { MessageRecord } from '@/types/vault';

export const TimelinePage: React.FC = () => {
  const { navigate, timezone } = useVault();
  const [platform, setPlatform] = useState('all');
  const [messages, setMessages] = useState<MessageRecord[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    vaultApi
      .getTimeline(platform, undefined, 250, 0)
      .then(setMessages)
      .finally(() => setLoading(false));
  }, [platform]);

  // Group by date separator
  const grouped = messages.reduce<Record<string, MessageRecord[]>>((acc, msg) => {
    const key = msg.normalized_timestamp
      ? msg.normalized_timestamp.slice(0, 10)
      : 'Unparsed Original Date';
    if (!acc[key]) acc[key] = [];
    acc[key].push(msg);
    return acc;
  }, {});

  const dates = Object.keys(grouped);

  return (
    <AppShell
      title="Chronological Timeline"
      subtitle="Unified cross-platform communication stream clearly separating original message timestamps from import times"
      actions={
        <select
          value={platform}
          onChange={(e) => setPlatform(e.target.value)}
          className="tv-input text-xs py-1.5"
        >
          <option value="all">All Platforms</option>
          <option value="whatsapp">WhatsApp Only</option>
          <option value="instagram">Instagram Only</option>
        </select>
      }
    >
      {loading ? (
        <div className="text-xs text-[#93a1b5] py-12 text-center">Building chronological timeline...</div>
      ) : messages.length === 0 ? (
        <EmptyState
          icon={<Clock size={22} />}
          title="Timeline Empty"
          description="Import WhatsApp or Instagram exports to view a chronological stream with date separators, media indicators, and source provenance."
        />
      ) : (
        <div className="space-y-6">
          {dates.map((dateKey) => (
            <div key={dateKey} className="space-y-2.5">
              <div className="sticky top-0 z-10 py-1.5 px-3 rounded bg-[#141a24] border border-[#232c3b] text-xs font-mono-code font-semibold text-blue-300 inline-block">
                {dateKey}
              </div>
              <div className="space-y-2 border-l border-[#232c3b] pl-4 ml-2">
                {grouped[dateKey].map((m) => (
                  <div key={m.id} className="tv-panel p-3.5 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <StatusBadge
                          label={m.platform}
                          tone={m.platform === 'whatsapp' ? 'green' : 'blue'}
                        />
                        <span className="text-xs font-semibold text-[#e6ebf2]">
                          {m.sender_display_name ?? '[System]'}
                        </span>
                        {m.attachments.length > 0 && (
                          <span className="inline-flex items-center gap-1 text-[11px] text-blue-300">
                            <Paperclip size={11} /> {m.attachments.length}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => navigate('conversation', m.conversation_id)}
                        className="text-[11px] text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer"
                      >
                        View Conversation <ExternalLink size={11} />
                      </button>
                    </div>
                    {m.text_content && (
                      <div className="text-xs text-[#e6ebf2] whitespace-pre-wrap">
                        {m.text_content}
                      </div>
                    )}
                    <div className="text-[10px] font-mono-code text-[#64748b] flex flex-wrap gap-3">
                      <span>Message Time: {formatTimestamp(m.normalized_timestamp, timezone)}</span>
                      <span>Original Text: {m.original_timestamp_text}</span>
                      <span>Imported: {formatTimestamp(m.imported_at, timezone)}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </AppShell>
  );
};
