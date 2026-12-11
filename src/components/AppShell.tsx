import React from 'react';
import { motion } from 'framer-motion';
import { Sidebar } from './Sidebar';
import { useVault } from '@/state/VaultContext';
import { ShieldCheck, Globe } from 'lucide-react';

const TIMEZONES = ['UTC', 'America/New_York', 'America/Los_Angeles', 'Europe/London', 'Asia/Kolkata', 'Asia/Tokyo'];

export const AppShell: React.FC<{
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}> = ({ title, subtitle, actions, children }) => {
  const { timezone, setTimezone } = useVault();

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#0b0e13]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="h-14 shrink-0 border-b border-[#1e2636] bg-[#0e121a] px-6 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-sm font-semibold text-[#e6ebf2] truncate">{title}</h1>
            {subtitle && <p className="text-xs text-[#64748b] truncate">{subtitle}</p>}
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <div className="flex items-center gap-1.5 text-xs text-[#93a1b5] bg-[#141a24] border border-[#232c3b] rounded px-2.5 py-1">
              <Globe size={13} className="text-[#64748b]" />
              <select
                aria-label="Display timezone"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="bg-transparent text-xs text-[#e6ebf2] focus:outline-none cursor-pointer"
              >
                {TIMEZONES.map((tz) => (
                  <option key={tz} value={tz} className="bg-[#11161f]">
                    {tz}
                  </option>
                ))}
              </select>
            </div>
            <div className="hidden lg:flex items-center gap-1.5 text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded px-2.5 py-1">
              <ShieldCheck size={13} />
              <span>Offline · SQLCipher + XChaCha20</span>
            </div>
            {actions}
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-6">
          <motion.div
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            className="max-w-7xl mx-auto"
          >
            {children}
          </motion.div>
        </main>
      </div>
    </div>
  );
};
