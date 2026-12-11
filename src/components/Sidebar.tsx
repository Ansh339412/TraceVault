import React from 'react';
import {
  LayoutDashboard,
  MessageSquare,
  Instagram,
  Users,
  Image,
  Search,
  Clock,
  Upload,
  CalendarClock,
  ShieldCheck,
  HardDriveDownload,
  FileText,
  Lock,
  Settings,
  ScrollText,
  Shield,
} from 'lucide-react';
import { useVault } from '@/state/VaultContext';
import type { PageId } from '@/types/vault';

interface NavGroup {
  label: string;
  items: { id: PageId; label: string; icon: React.ReactNode }[];
}

const navGroups: NavGroup[] = [
  {
    label: 'Archive',
    items: [
      { id: 'dashboard', label: 'Vault Dashboard', icon: <LayoutDashboard size={16} /> },
      { id: 'whatsapp', label: 'WhatsApp Archive', icon: <MessageSquare size={16} /> },
      { id: 'instagram', label: 'Instagram Archive', icon: <Instagram size={16} /> },
      { id: 'contacts', label: 'Contact Directory', icon: <Users size={16} /> },
      { id: 'media', label: 'Media Library', icon: <Image size={16} /> },
    ],
  },
  {
    label: 'Investigation',
    items: [
      { id: 'search', label: 'Global Search', icon: <Search size={16} /> },
      { id: 'timeline', label: 'Chronological Timeline', icon: <Clock size={16} /> },
      { id: 'reports', label: 'Evidence Reports', icon: <FileText size={16} /> },
    ],
  },
  {
    label: 'Operations',
    items: [
      { id: 'import', label: 'Import Center', icon: <Upload size={16} /> },
      { id: 'scheduler', label: 'Scheduled Jobs', icon: <CalendarClock size={16} /> },
      { id: 'integrity', label: 'Integrity Center', icon: <ShieldCheck size={16} /> },
      { id: 'backups', label: 'Encrypted Backups', icon: <HardDriveDownload size={16} /> },
    ],
  },
  {
    label: 'Security',
    items: [
      { id: 'security', label: 'Security Settings', icon: <Settings size={16} /> },
      { id: 'audit', label: 'Audit Log', icon: <ScrollText size={16} /> },
    ],
  },
];

export const Sidebar: React.FC = () => {
  const { page, navigate, lockNow, status } = useVault();

  return (
    <aside className="w-64 shrink-0 bg-[#0e121a] border-r border-[#1e2636] flex flex-col h-full select-none">
      <div className="px-4 py-4 border-b border-[#1e2636] flex items-center gap-2.5">
        <div className="w-8 h-8 rounded bg-blue-500/15 border border-blue-500/35 flex items-center justify-center text-blue-400">
          <Shield size={18} />
        </div>
        <div>
          <div className="text-sm font-semibold tracking-wide text-[#e6ebf2]">TraceVault</div>
          <div className="text-[11px] text-[#64748b] font-mono-code">
            ENCRYPTED VAULT · v{status?.key_version ?? 1}
          </div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-5">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#64748b]">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active =
                  page === item.id ||
                  (page === 'conversation' && (item.id === 'whatsapp' || item.id === 'instagram'));
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-blue-500/15 text-blue-300 border border-blue-500/30'
                        : 'text-[#93a1b5] hover:bg-[#151b26] hover:text-[#e6ebf2] border border-transparent'
                    }`}
                  >
                    <span className={active ? 'text-blue-400' : 'text-[#64748b]'}>{item.icon}</span>
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-[#1e2636] space-y-2">
        <div className="text-[11px] text-[#64748b] px-1 flex items-center justify-between">
          <span>Auto-lock</span>
          <span className="font-mono-code text-[#93a1b5]">{status?.auto_lock_minutes ?? 15}m</span>
        </div>
        <button
          type="button"
          onClick={() => void lockNow()}
          className="w-full tv-btn-secondary flex items-center justify-center gap-2 text-xs py-2"
        >
          <Lock size={14} className="text-blue-400" />
          Lock Vault Immediately
        </button>
      </div>
    </aside>
  );
};
