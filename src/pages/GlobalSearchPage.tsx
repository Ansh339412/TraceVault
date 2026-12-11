import React, { useState } from 'react';
import { Search, ExternalLink } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { EmptyState } from '@/components/EmptyState';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { SearchResultItem } from '@/types/vault';

export const GlobalSearchPage: React.FC = () => {
  const { navigate, timezone } = useVault();
  const [query, setQuery] = useState('');
  const [platform, setPlatform] = useState<'all' | 'whatsapp' | 'instagram'>('all');
  const [messageType, setMessageType] = useState('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [hasAttachment, setHasAttachment] = useState<'any' | 'yes' | 'no'>('any');
  const [results, setResults] = useState<SearchResultItem[]>([]);
  const [searched, setSearched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runSearch = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await vaultApi.searchMessages({
        query,
        platform,
        contact_id: null,
        date_from: dateFrom || null,
        date_to: dateTo || null,
        message_type: messageType === 'all' ? null : messageType,
        has_attachment: hasAttachment === 'any' ? null : hasAttachment === 'yes',
        source_file_id: null,
        limit: 200,
        offset: 0,
      });
      setResults(res);
      setSearched(true);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Global Search"
      subtitle="Encrypted-at-rest SQLite FTS5 full-text search across all archived WhatsApp & Instagram records"
    >
      <form onSubmit={runSearch} className="tv-panel p-5 mb-5 space-y-3.5">
        <div className="flex gap-2.5">
          <div className="relative flex-1">
            <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search keywords, phrases, or sender names..."
              className="tv-input w-full pl-9"
            />
          </div>
          <button type="submit" disabled={busy} className="tv-btn-primary px-5">
            {busy ? 'Searching...' : 'Search Vault'}
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 text-xs">
          <select
            value={platform}
            onChange={(e) => setPlatform(e.target.value as 'all' | 'whatsapp' | 'instagram')}
            className="tv-input"
          >
            <option value="all">All Platforms</option>
            <option value="whatsapp">WhatsApp</option>
            <option value="instagram">Instagram</option>
          </select>
          <select
            value={messageType}
            onChange={(e) => setMessageType(e.target.value)}
            className="tv-input"
          >
            <option value="all">All Message Types</option>
            <option value="text">Text</option>
            <option value="media">Media</option>
            <option value="shared_content">Shared Content</option>
            <option value="system">System</option>
          </select>
          <select
            value={hasAttachment}
            onChange={(e) => setHasAttachment(e.target.value as 'any' | 'yes' | 'no')}
            className="tv-input"
          >
            <option value="any">Attachments: Any</option>
            <option value="yes">With Attachments</option>
            <option value="no">Without Attachments</option>
          </select>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="tv-input"
            aria-label="Date from"
          />
          <input
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="tv-input"
            aria-label="Date to"
          />
        </div>
      </form>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {error}
        </div>
      )}

      {!searched ? (
        <EmptyState
          icon={<Search size={22} />}
          title="Offline Encrypted Full-Text Search"
          description="Enter keywords or apply filters above to query the encrypted SQLite FTS5 index. The search index is stored inside vault.db.enc and remains unreadable when the vault is locked."
        />
      ) : results.length === 0 ? (
        <EmptyState
          icon={<Search size={22} />}
          title="No Matching Messages"
          description="Try broadening your search keywords or clearing date and platform filters."
        />
      ) : (
        <div className="space-y-2.5">
          <div className="text-xs text-[#93a1b5]">{results.length} matching message(s)</div>
          {results.map((item) => (
            <div key={item.message.id} className="tv-panel p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <StatusBadge
                    label={item.message.platform}
                    tone={item.message.platform === 'whatsapp' ? 'green' : 'blue'}
                  />
                  <span className="text-xs font-semibold text-[#e6ebf2]">
                    {item.conversation_title}
                  </span>
                  <span className="text-xs text-[#93a1b5]">
                    · {item.message.sender_display_name ?? '[System]'}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => navigate('conversation', item.message.conversation_id)}
                  className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer"
                >
                  Open Thread <ExternalLink size={12} />
                </button>
              </div>
              <div className="text-sm text-[#e6ebf2] whitespace-pre-wrap">
                {item.snippet || item.message.text_content}
              </div>
              <div className="text-[11px] font-mono-code text-[#64748b] flex flex-wrap gap-4">
                <span>Normalized: {formatTimestamp(item.message.normalized_timestamp, timezone)}</span>
                <span>Original: {item.message.original_timestamp_text}</span>
                <span>Imported: {formatTimestamp(item.message.imported_at, timezone)}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </AppShell>
  );
};
