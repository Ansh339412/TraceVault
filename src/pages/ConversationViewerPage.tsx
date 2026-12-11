import React, { useEffect, useState } from 'react';
import {
  ArrowLeft,
  FileText,
  Paperclip,
  AlertCircle,
  ExternalLink,
  Eye,
  ShieldCheck,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatBytes, formatShortHash, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { MessageRecord } from '@/types/vault';

export const ConversationViewerPage: React.FC = () => {
  const { selectedConversationId, navigate, timezone } = useVault();
  const [messages, setMessages] = useState<MessageRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [previewMap, setPreviewMap] = useState<Record<string, string>>({});
  const [previewError, setPreviewError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedConversationId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    vaultApi
      .getConversationMessages(selectedConversationId, 1000, 0)
      .then(setMessages)
      .finally(() => setLoading(false));
  }, [selectedConversationId]);

  const handlePreview = async (attachmentId: string) => {
    setPreviewError(null);
    try {
      const dataUrl = await vaultApi.getDecryptedMediaPreview(attachmentId);
      setPreviewMap((prev) => ({ ...prev, [attachmentId]: dataUrl }));
    } catch (e) {
      setPreviewError(String(e));
    }
  };

  return (
    <AppShell
      title="Conversation Viewer"
      subtitle={
        selectedConversationId
          ? `Conversation ID: ${selectedConversationId} · Original & normalized timestamps preserved separately`
          : 'Select a conversation from WhatsApp or Instagram archive'
      }
      actions={
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => navigate('dashboard')}
            className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
          >
            <ArrowLeft size={14} /> Back
          </button>
          <button
            type="button"
            onClick={() => navigate('reports')}
            className="tv-btn-primary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
          >
            <FileText size={14} /> Generate PDF Report
          </button>
        </div>
      }
    >
      {previewError && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {previewError}
        </div>
      )}

      {loading ? (
        <div className="text-xs text-[#93a1b5] py-12 text-center">
          Decrypting conversation records...
        </div>
      ) : messages.length === 0 ? (
        <div className="tv-panel p-8 text-center text-xs text-[#93a1b5]">
          No messages in this conversation.
        </div>
      ) : (
        <div className="space-y-2.5">
          {messages.map((m) => (
            <div
              key={m.id}
              className={`tv-panel p-4 ${
                m.message_type === 'system' ? 'bg-[#0e131b] border-dashed' : ''
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold text-[#e6ebf2]">
                    {m.sender_display_name ?? '[System Message]'}
                  </span>
                  <StatusBadge
                    label={m.message_type}
                    tone={m.message_type === 'system' ? 'neutral' : 'blue'}
                  />
                </div>
                <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono-code text-[#64748b]">
                  <span title="Normalized timestamp displayed in selected timezone">
                    Normalized: {formatTimestamp(m.normalized_timestamp, timezone)}
                  </span>
                  <span title="Verbatim original timestamp from export">
                    Original: {m.original_timestamp_text}
                  </span>
                </div>
              </div>

              {m.text_content && (
                <div className="text-sm text-[#e6ebf2] whitespace-pre-wrap leading-relaxed">
                  {m.text_content}
                </div>
              )}

              {m.attachments.length > 0 && (
                <div className="mt-3 space-y-2">
                  {m.attachments.map((att) => (
                    <div
                      key={att.id}
                      className={`p-3 rounded border text-xs ${
                        att.is_missing
                          ? 'bg-amber-500/8 border-amber-500/30 text-amber-200'
                          : 'bg-[#0d1118] border-[#232c3b] text-[#e6ebf2]'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          {att.is_missing ? (
                            <AlertCircle size={14} className="text-amber-400" />
                          ) : (
                            <Paperclip size={14} className="text-blue-400" />
                          )}
                          <span className="font-medium">{att.original_filename}</span>
                          <StatusBadge
                            label={att.is_missing ? 'Missing in Export' : att.media_type}
                            tone={att.is_missing ? 'amber' : 'green'}
                          />
                        </div>
                        {!att.is_missing && (
                          <div className="flex items-center gap-3">
                            <span className="font-mono-code text-[11px] text-[#64748b]">
                              {formatBytes(att.size_bytes)} · SHA-256:{' '}
                              {formatShortHash(att.sha256, 8)}
                            </span>
                            {att.media_type === 'image' && !previewMap[att.id] && (
                              <button
                                type="button"
                                onClick={() => void handlePreview(att.id)}
                                className="tv-btn-secondary text-[11px] py-1 px-2 inline-flex items-center gap-1"
                              >
                                <Eye size={12} /> Decrypt Preview
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                      {att.is_missing && att.missing_reason && (
                        <div className="text-[11px] opacity-85 mt-1">{att.missing_reason}</div>
                      )}
                      {previewMap[att.id] && (
                        <div className="mt-2.5">
                          <img
                            src={previewMap[att.id]}
                            alt={att.original_filename}
                            className="max-h-72 rounded border border-[#232c3b]"
                          />
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {m.shared_contents.length > 0 && (
                <div className="mt-3 space-y-2">
                  {m.shared_contents.map((sc) => (
                    <div
                      key={sc.id}
                      className="p-3 rounded bg-blue-500/8 border border-blue-500/25 text-xs space-y-1"
                    >
                      <div className="flex items-center gap-2 text-blue-300 font-medium">
                        <ExternalLink size={13} />
                        <span>Shared {sc.content_type.toUpperCase()} Reference (URL Only)</span>
                        {sc.owner_handle && (
                          <span className="text-[#93a1b5]">by @{sc.owner_handle}</span>
                        )}
                      </div>
                      <div className="font-mono-code text-[11px] text-[#e6ebf2] break-all">
                        {sc.source_url}
                      </div>
                      {sc.title && <div className="text-[#93a1b5]">{sc.title}</div>}
                      <div className="text-[11px] text-[#64748b]">{sc.note}</div>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-2.5 pt-2 border-t border-[#19202e] flex items-center justify-between text-[10px] text-[#64748b] font-mono-code">
                <span className="inline-flex items-center gap-1">
                  <ShieldCheck size={11} /> Source: {m.source_file_id}
                  {m.provenance_note ? ` · ${m.provenance_note}` : ''}
                </span>
                <span>Imported: {formatTimestamp(m.imported_at, timezone)}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </AppShell>
  );
};
