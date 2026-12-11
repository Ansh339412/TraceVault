import React, { useEffect, useState } from 'react';
import { MessageSquare, Instagram, Search, Users, Image, Upload, ChevronRight } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { EmptyState } from '@/components/EmptyState';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { ConversationSummary, Platform } from '@/types/vault';

export const PlatformArchivePage: React.FC<{ platform: Platform }> = ({ platform }) => {
  const { navigate, timezone } = useVault();
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    vaultApi
      .listConversations(platform)
      .then((res) => {
        if (active) setConversations(res);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [platform]);

  const filtered = conversations.filter((c) =>
    c.title.toLowerCase().includes(filter.trim().toLowerCase())
  );

  const isWhatsApp = platform === 'whatsapp';

  return (
    <AppShell
      title={isWhatsApp ? 'WhatsApp Archive' : 'Instagram Archive'}
      subtitle={
        isWhatsApp
          ? 'Archived WhatsApp conversations from official TXT and ZIP exports'
          : 'Archived Instagram Direct threads from official Meta JSON and HTML exports'
      }
      actions={
        <button
          type="button"
          onClick={() => navigate('import')}
          className="tv-btn-primary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
        >
          <Upload size={14} />
          Import {isWhatsApp ? 'WhatsApp' : 'Instagram'} Export
        </button>
      }
    >
      <div className="mb-4 flex items-center gap-3">
        <div className="relative flex-1 max-w-md">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={`Filter ${isWhatsApp ? 'WhatsApp' : 'Instagram'} conversations...`}
            className="tv-input w-full pl-9"
          />
        </div>
        <StatusBadge label={`${filtered.length} conversation(s)`} tone="blue" />
      </div>

      {loading ? (
        <div className="text-xs text-[#93a1b5] py-12 text-center">Loading archived conversations...</div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={isWhatsApp ? <MessageSquare size={22} /> : <Instagram size={22} />}
          title={`No ${isWhatsApp ? 'WhatsApp' : 'Instagram'} Conversations Archived`}
          description={
            isWhatsApp
              ? 'Export a chat from WhatsApp (TXT or ZIP with media) and import it via the Import Center. Original exports are preserved byte-for-byte in encrypted storage.'
              : 'Request your official Instagram Data Download (JSON recommended) from Meta Accounts Center and import the ZIP or folder via the Import Center.'
          }
          action={
            <button
              type="button"
              onClick={() => navigate('import')}
              className="tv-btn-primary inline-flex items-center gap-2"
            >
              <Upload size={15} />
              Go to Import Center
            </button>
          }
        />
      ) : (
        <div className="tv-panel divide-y divide-[#1b2230]">
          {filtered.map((conv) => (
            <button
              key={conv.id}
              type="button"
              onClick={() => navigate('conversation', conv.id)}
              className="w-full px-5 py-4 flex items-center justify-between gap-4 hover:bg-[#151c28] transition-colors text-left cursor-pointer"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2.5 mb-1">
                  <span className="text-sm font-semibold text-[#e6ebf2] truncate">
                    {conv.title}
                  </span>
                  {conv.is_group && <StatusBadge label="Group" tone="blue" />}
                </div>
                <div className="flex items-center gap-4 text-xs text-[#93a1b5]">
                  <span className="inline-flex items-center gap-1">
                    <Users size={12} /> {conv.participant_count} participants
                  </span>
                  <span>{conv.message_count.toLocaleString()} messages</span>
                  <span className="inline-flex items-center gap-1">
                    <Image size={12} /> {conv.media_count} media
                  </span>
                </div>
              </div>
              <div className="text-right shrink-0 flex items-center gap-3">
                <div>
                  <div className="text-[11px] text-[#64748b]">Latest Message</div>
                  <div className="text-xs font-mono-code text-[#93a1b5]">
                    {formatTimestamp(conv.last_message_at, timezone)}
                  </div>
                </div>
                <ChevronRight size={16} className="text-[#64748b]" />
              </div>
            </button>
          ))}
        </div>
      )}
    </AppShell>
  );
};
