import React, { useEffect, useState } from 'react';
import { Image, Search, Eye, ExternalLink, AlertCircle } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { EmptyState } from '@/components/EmptyState';
import { vaultApi } from '@/lib/tauri';
import { formatBytes, formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { AttachmentRecord } from '@/types/vault';

export const MediaLibraryPage: React.FC = () => {
  const { navigate, timezone } = useVault();
  const [items, setItems] = useState<AttachmentRecord[]>([]);
  const [platform, setPlatform] = useState('all');
  const [mediaType, setMediaType] = useState('all');
  const [search, setSearch] = useState('');
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<string | null>(null);
  const [previewErr, setPreviewErr] = useState<string | null>(null);

  const load = async () => {
    const res = await vaultApi.listMedia(platform, mediaType, search, 250, 0);
    setItems(res);
  };

  useEffect(() => {
    void load();
  }, [platform, mediaType]);

  // Detect duplicate media by SHA-256
  const hashCounts = items.reduce<Record<string, number>>((acc, item) => {
    if (item.sha256) acc[item.sha256] = (acc[item.sha256] ?? 0) + 1;
    return acc;
  }, {});

  const openPreview = async (item: AttachmentRecord) => {
    setPreviewId(item.id);
    setPreviewData(null);
    setPreviewErr(null);
    try {
      const dataUrl = await vaultApi.getDecryptedMediaPreview(item.id);
      setPreviewData(dataUrl);
    } catch (e) {
      setPreviewErr(String(e));
    }
  };

  return (
    <AppShell
      title="Media Library"
      subtitle="Encrypted attachments decrypted on-demand in memory only — never written to plaintext temp folders"
    >
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void load()}
            placeholder="Search filename..."
            className="tv-input w-full pl-9"
          />
        </div>
        <select value={platform} onChange={(e) => setPlatform(e.target.value)} className="tv-input text-xs">
          <option value="all">All Platforms</option>
          <option value="whatsapp">WhatsApp</option>
          <option value="instagram">Instagram</option>
        </select>
        <select value={mediaType} onChange={(e) => setMediaType(e.target.value)} className="tv-input text-xs">
          <option value="all">All Types</option>
          <option value="image">Images</option>
          <option value="video">Videos</option>
          <option value="voice_note">Voice Notes</option>
          <option value="audio">Audio</option>
          <option value="document">Documents</option>
        </select>
        <button type="button" onClick={() => void load()} className="tv-btn-secondary text-xs py-2 px-3">
          Apply Filter
        </button>
      </div>

      {items.length === 0 ? (
        <EmptyState
          icon={<Image size={22} />}
          title="No Media Records Found"
          description="Imported photos, videos, voice notes, documents, and missing-media placeholders will appear here with SHA-256 integrity status and duplicate detection."
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
          {items.map((item) => {
            const isDup = item.sha256 ? (hashCounts[item.sha256] ?? 0) > 1 : false;
            return (
              <div key={item.id} className="tv-panel p-4 flex flex-col justify-between gap-3">
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs font-semibold text-[#e6ebf2] break-all">
                      {item.original_filename}
                    </div>
                    <StatusBadge
                      label={item.is_missing ? 'Missing' : item.integrity_status}
                      tone={
                        item.is_missing
                          ? 'amber'
                          : item.integrity_status === 'verified'
                          ? 'green'
                          : item.integrity_status === 'mismatch'
                          ? 'red'
                          : 'neutral'
                      }
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusBadge label={item.platform} tone="blue" />
                    <StatusBadge label={item.media_type} tone="neutral" />
                    {isDup && <StatusBadge label="Duplicate SHA-256" tone="amber" />}
                  </div>
                  <div className="text-[11px] font-mono-code text-[#64748b] space-y-0.5">
                    <div>Size: {formatBytes(item.size_bytes)}</div>
                    <div>SHA-256: {formatShortHash(item.sha256, 10)}</div>
                    <div>Date: {formatTimestamp(item.created_at, timezone)}</div>
                    {item.sender_name && <div>Sender: {item.sender_name}</div>}
                  </div>
                  {item.is_missing && item.missing_reason && (
                    <div className="text-[11px] text-amber-300 flex items-start gap-1.5">
                      <AlertCircle size={13} className="shrink-0 mt-0.5" />
                      <span>{item.missing_reason}</span>
                    </div>
                  )}
                </div>

                {previewId === item.id && previewData && item.media_type === 'image' && (
                  <img
                    src={previewData}
                    alt={item.original_filename}
                    className="max-h-48 w-full object-contain rounded bg-[#090c11] border border-[#1e2636]"
                  />
                )}
                {previewId === item.id && previewErr && (
                  <div className="text-[11px] text-red-300">{previewErr}</div>
                )}

                <div className="flex items-center justify-between pt-2 border-t border-[#1b2230]">
                  {!item.is_missing && item.media_type === 'image' ? (
                    <button
                      type="button"
                      onClick={() => void openPreview(item)}
                      className="tv-btn-secondary text-[11px] py-1 px-2.5 inline-flex items-center gap-1"
                    >
                      <Eye size={12} /> Decrypt Preview
                    </button>
                  ) : (
                    <span className="text-[11px] text-[#64748b]">In-vault encrypted</span>
                  )}
                  <button
                    type="button"
                    onClick={() => navigate('conversation', item.conversation_id)}
                    className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer"
                  >
                    Source Chat <ExternalLink size={12} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </AppShell>
  );
};
