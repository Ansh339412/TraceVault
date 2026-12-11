import React, { useEffect, useState } from 'react';
import { Users, Link2, Unlink, History, Search } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { EmptyState } from '@/components/EmptyState';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { ContactRecord } from '@/types/vault';

export const ContactsPage: React.FC = () => {
  const { timezone } = useVault();
  const [contacts, setContacts] = useState<ContactRecord[]>([]);
  const [platform, setPlatform] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [activeContact, setActiveContact] = useState<ContactRecord | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = async () => {
    const res = await vaultApi.listContacts(platform);
    setContacts(res);
  };

  useEffect(() => {
    void load();
  }, [platform]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev.slice(-1), id]
    );
  };

  const handleLink = async () => {
    if (selectedIds.length !== 2) return;
    await vaultApi.linkContacts(selectedIds[0], selectedIds[1]);
    setSelectedIds([]);
    setStatusMsg('Contacts manually linked under a shared identity group.');
    await load();
  };

  const handleUnlink = async (id: string) => {
    await vaultApi.unlinkContact(id);
    setStatusMsg('Contact unlinked from identity group.');
    await load();
  };

  const filtered = contacts.filter((c) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      c.display_name.toLowerCase().includes(q) ||
      (c.username?.toLowerCase().includes(q) ?? false) ||
      (c.phone_number?.toLowerCase().includes(q) ?? false)
    );
  });

  return (
    <AppShell
      title="Contact Directory"
      subtitle="Platform-isolated identities with manual cross-platform linking & identity change history"
      actions={
        selectedIds.length === 2 ? (
          <button
            type="button"
            onClick={() => void handleLink()}
            className="tv-btn-primary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
          >
            <Link2 size={14} />
            Link Selected (2)
          </button>
        ) : null
      }
    >
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search display name, username, or phone..."
            className="tv-input w-full pl-9"
          />
        </div>
        <select
          value={platform}
          onChange={(e) => setPlatform(e.target.value)}
          className="tv-input text-xs"
        >
          <option value="all">All Platforms</option>
          <option value="whatsapp">WhatsApp Only</option>
          <option value="instagram">Instagram Only</option>
        </select>
        <span className="text-xs text-[#64748b]">
          Select any 2 contacts to manually link them without auto-merging.
        </span>
      </div>

      {statusMsg && (
        <div className="mb-4 p-3 rounded bg-blue-500/10 border border-blue-500/30 text-xs text-blue-200">
          {statusMsg}
        </div>
      )}

      {filtered.length === 0 ? (
        <EmptyState
          icon={<Users size={22} />}
          title="No Contacts Found"
          description="Contacts are automatically cataloged per-platform during WhatsApp and Instagram export imports. TraceVault never infers that two accounts belong to the same person based on matching names."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2 tv-panel overflow-hidden">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1e2636] text-[11px] uppercase tracking-wider text-[#64748b] bg-[#0f141c]">
                  <th className="py-2.5 px-3 w-8">Link</th>
                  <th className="py-2.5 px-3">Contact</th>
                  <th className="py-2.5 px-3">Platform</th>
                  <th className="py-2.5 px-3">Messages</th>
                  <th className="py-2.5 px-3">Media</th>
                  <th className="py-2.5 px-3">Last Observed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1b2230] text-xs">
                {filtered.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => setActiveContact(c)}
                    className={`hover:bg-[#151c28] cursor-pointer ${
                      activeContact?.id === c.id ? 'bg-[#161f2e]' : ''
                    }`}
                  >
                    <td className="py-3 px-3" onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={selectedIds.includes(c.id)}
                        onChange={() => toggleSelect(c.id)}
                        className="accent-blue-500"
                      />
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-semibold text-[#e6ebf2]">{c.display_name}</div>
                      <div className="text-[11px] text-[#64748b] font-mono-code">
                        {c.username ? `@${c.username}` : c.phone_number ?? c.id}
                      </div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5">
                        <StatusBadge
                          label={c.platform}
                          tone={c.platform === 'whatsapp' ? 'green' : 'blue'}
                        />
                        {c.linked_group_id && <StatusBadge label="Linked" tone="amber" />}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[#e6ebf2]">
                      {c.message_count.toLocaleString()}
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[#93a1b5]">{c.media_count}</td>
                    <td className="py-3 px-3 font-mono-code text-[#93a1b5]">
                      {formatTimestamp(c.last_observed_at, timezone)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="tv-panel p-5 h-fit space-y-4">
            {activeContact ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-[#e6ebf2]">
                      {activeContact.display_name}
                    </h3>
                    <div className="text-[11px] font-mono-code text-[#64748b]">
                      ID: {activeContact.id}
                    </div>
                  </div>
                  <StatusBadge label={activeContact.platform} tone="blue" />
                </div>

                <div className="space-y-2 text-xs border-t border-[#1e2636] pt-3">
                  <DetailRow label="Username" value={activeContact.username ?? 'Not provided'} />
                  <DetailRow label="Phone" value={activeContact.phone_number ?? 'Not provided'} />
                  <DetailRow
                    label="First Observed"
                    value={formatTimestamp(activeContact.first_observed_at, timezone)}
                  />
                  <DetailRow
                    label="Last Observed"
                    value={formatTimestamp(activeContact.last_observed_at, timezone)}
                  />
                  <DetailRow
                    label="Conversations"
                    value={String(activeContact.conversation_count)}
                  />
                </div>

                {activeContact.linked_group_id && (
                  <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 space-y-2">
                    <div className="text-xs text-amber-200 font-medium">
                      Manual Link Group: {activeContact.linked_group_id}
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleUnlink(activeContact.id)}
                      className="tv-btn-secondary text-xs py-1 px-2.5 inline-flex items-center gap-1.5"
                    >
                      <Unlink size={12} /> Unlink This Contact
                    </button>
                  </div>
                )}

                <div className="border-t border-[#1e2636] pt-3">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-[#93a1b5] mb-2">
                    <History size={13} /> Identity History
                  </div>
                  {activeContact.identity_history.length === 0 ? (
                    <p className="text-xs text-[#64748b]">No name or username changes observed.</p>
                  ) : (
                    <div className="space-y-2">
                      {activeContact.identity_history.map((h, i) => (
                        <div key={i} className="text-[11px] p-2 rounded bg-[#0d1118] border border-[#1e2636]">
                          <div className="text-[#e6ebf2]">
                            {h.field_name}: {h.old_value ?? '—'} → {h.new_value}
                          </div>
                          <div className="text-[#64748b] font-mono-code">
                            {formatTimestamp(h.observed_at, timezone)}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="text-xs text-[#64748b] py-8 text-center">
                Select a contact to inspect stable ID, provenance metadata, and identity history.
              </div>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
};

const DetailRow: React.FC<{ label: string; value: string }> = ({ label, value }) => (
  <div className="flex justify-between gap-2">
    <span className="text-[#64748b]">{label}</span>
    <span className="text-[#e6ebf2] font-mono-code text-right break-all">{value}</span>
  </div>
);
