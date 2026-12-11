import React, { useEffect, useState } from 'react';
import {
  Users,
  MessageSquare,
  Instagram,
  Database,
  Image,
  HardDrive,
  Upload,
  ShieldCheck,
  CalendarClock,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { EmptyState } from '@/components/EmptyState';
import { vaultApi } from '@/lib/tauri';
import { formatBytes, formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { DashboardStats } from '@/types/vault';

export const DashboardPage: React.FC = () => {
  const { navigate, timezone } = useVault();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await vaultApi.getDashboardStats();
      setStats(data);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <AppShell
      title="Vault Dashboard"
      subtitle="Live metrics computed directly from encrypted SQLCipher records"
      actions={
        <button
          type="button"
          onClick={() => void load()}
          className="tv-btn-secondary inline-flex items-center gap-1.5 text-xs py-1.5 px-3"
        >
          <RefreshCw size={13} />
          Refresh
        </button>
      }
    >
      {error && (
        <div className="p-3 mb-4 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {error}
        </div>
      )}

      {loading && !stats ? (
        <div className="text-xs text-[#93a1b5] py-12 text-center">Loading vault telemetry...</div>
      ) : stats ? (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
            <StatCard
              label="Archived Contacts"
              value={stats.total_contacts.toLocaleString()}
              icon={<Users size={16} className="text-blue-400" />}
              onClick={() => navigate('contacts')}
            />
            <StatCard
              label="WhatsApp Chats"
              value={stats.whatsapp_conversations.toLocaleString()}
              icon={<MessageSquare size={16} className="text-emerald-400" />}
              onClick={() => navigate('whatsapp')}
            />
            <StatCard
              label="Instagram Threads"
              value={stats.instagram_conversations.toLocaleString()}
              icon={<Instagram size={16} className="text-blue-300" />}
              onClick={() => navigate('instagram')}
            />
            <StatCard
              label="Total Messages"
              value={stats.total_messages.toLocaleString()}
              icon={<Database size={16} className="text-blue-400" />}
              onClick={() => navigate('timeline')}
            />
            <StatCard
              label="Preserved Media"
              value={stats.media_count.toLocaleString()}
              icon={<Image size={16} className="text-blue-400" />}
              onClick={() => navigate('media')}
            />
            <StatCard
              label="Encrypted Storage"
              value={formatBytes(stats.encrypted_storage_bytes)}
              icon={<HardDrive size={16} className="text-[#93a1b5]" />}
              onClick={() => navigate('backups')}
            />
          </div>

          {stats.total_messages === 0 ? (
            <EmptyState
              icon={<Upload size={22} />}
              title="Your Encrypted Vault Is Ready"
              description="No WhatsApp or Instagram exports have been imported yet. Import official platform export archives (ZIP, TXT, JSON, or HTML) via the Import Center to begin building your verifiable personal archive."
              action={
                <button
                  type="button"
                  onClick={() => navigate('import')}
                  className="tv-btn-primary inline-flex items-center gap-2"
                >
                  <Upload size={15} />
                  Open Import Center
                </button>
              }
            />
          ) : null}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="tv-panel p-5 space-y-3.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
                Operational Status
              </div>
              <StatusRow
                icon={<Upload size={15} className="text-blue-400" />}
                label="Latest Import"
                value={
                  stats.latest_import_at
                    ? formatTimestamp(stats.latest_import_at, timezone)
                    : 'No imports recorded'
                }
                badge={
                  stats.latest_import_status ? (
                    <StatusBadge
                      label={stats.latest_import_status}
                      tone={stats.latest_import_status === 'completed' ? 'green' : 'amber'}
                    />
                  ) : null
                }
              />
              <StatusRow
                icon={<CalendarClock size={15} className="text-blue-400" />}
                label="Next Scheduled Check"
                value={
                  stats.next_scheduled_check
                    ? formatTimestamp(stats.next_scheduled_check, timezone)
                    : 'Not scheduled in OS'
                }
              />
              <StatusRow
                icon={<HardDrive size={15} className="text-blue-400" />}
                label="Encrypted Backup"
                value={
                  stats.last_backup_at
                    ? formatTimestamp(stats.last_backup_at, timezone)
                    : 'No verified backup'
                }
                badge={
                  stats.last_backup_status ? (
                    <StatusBadge
                      label={stats.last_backup_status}
                      tone={stats.last_backup_status === 'verified' ? 'green' : 'red'}
                    />
                  ) : null
                }
              />
              <StatusRow
                icon={<ShieldCheck size={15} className="text-blue-400" />}
                label="Last Integrity Verification"
                value={
                  stats.last_integrity_check_at
                    ? formatTimestamp(stats.last_integrity_check_at, timezone)
                    : 'Not yet run'
                }
                badge={
                  stats.last_integrity_status ? (
                    <StatusBadge
                      label={stats.last_integrity_status}
                      tone={stats.last_integrity_status === 'passed' ? 'green' : 'red'}
                    />
                  ) : null
                }
              />
            </div>

            <div className="tv-panel p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-xs font-semibold uppercase tracking-wider text-[#93a1b5]">
                  Security & Integrity Alerts
                </div>
                <StatusBadge
                  label={`${stats.security_alerts.length} Active`}
                  tone={stats.security_alerts.length === 0 ? 'green' : 'amber'}
                />
              </div>

              {stats.security_alerts.length === 0 ? (
                <div className="p-4 rounded bg-[#0e131b] border border-[#1d2636] text-xs text-emerald-300 flex items-center gap-2">
                  <ShieldCheck size={16} />
                  All active checks nominal. No security or integrity anomalies detected.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {stats.security_alerts.map((alert) => (
                    <div
                      key={alert.id}
                      className={`p-3.5 rounded border text-xs ${
                        alert.severity === 'critical'
                          ? 'bg-red-500/10 border-red-500/30 text-red-200'
                          : alert.severity === 'warning'
                          ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
                          : 'bg-blue-500/10 border-blue-500/30 text-blue-200'
                      }`}
                    >
                      <div className="flex items-center gap-2 font-semibold mb-1">
                        <AlertTriangle size={14} />
                        <span>{alert.title}</span>
                      </div>
                      <p className="opacity-90 leading-relaxed">{alert.description}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </AppShell>
  );
};

const StatCard: React.FC<{
  label: string;
  value: string;
  icon: React.ReactNode;
  onClick: () => void;
}> = ({ label, value, icon, onClick }) => (
  <button
    type="button"
    onClick={onClick}
    className="tv-panel p-4 text-left hover:border-blue-500/40 transition-colors cursor-pointer"
  >
    <div className="flex items-center justify-between mb-2.5">
      <span className="text-[11px] font-medium text-[#93a1b5]">{label}</span>
      {icon}
    </div>
    <div className="text-xl font-semibold text-[#e6ebf2] font-mono-code">{value}</div>
  </button>
);

const StatusRow: React.FC<{
  icon: React.ReactNode;
  label: string;
  value: string;
  badge?: React.ReactNode;
}> = ({ icon, label, value, badge }) => (
  <div className="flex items-center justify-between gap-3 py-2 border-b border-[#1b2230] last:border-b-0">
    <div className="flex items-center gap-2.5 min-w-0">
      {icon}
      <span className="text-xs text-[#93a1b5]">{label}</span>
    </div>
    <div className="flex items-center gap-2 shrink-0">
      <span className="text-xs font-mono-code text-[#e6ebf2]">{value}</span>
      {badge}
    </div>
  </div>
);
