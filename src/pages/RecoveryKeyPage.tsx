import React, { useState } from 'react';
import { ShieldAlert, Copy, Check, ArrowRight, Key } from 'lucide-react';
import { useVault } from '@/state/VaultContext';

export const RecoveryKeyPage: React.FC = () => {
  const { pendingRecovery, setPendingRecovery, navigate } = useVault();
  const [copied, setCopied] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  const recoveryKey = pendingRecovery?.recovery_key ?? '';

  const handleCopy = async () => {
    if (!recoveryKey) return;
    await navigator.clipboard.writeText(recoveryKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  const handleContinue = () => {
    setPendingRecovery(null);
    navigate('dashboard');
  };

  return (
    <div className="min-h-screen bg-[#0b0e13] flex items-center justify-center p-8">
      <div className="max-w-2xl w-full tv-panel p-7">
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/35 flex items-center justify-center text-amber-400">
            <Key size={20} />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-[#e6ebf2]">
              Save Your Offline Recovery Key
            </h1>
            <p className="text-xs text-[#93a1b5]">
              Shown once during initialization · 256-bit CSPRNG key with SHA-256 checksum
            </p>
          </div>
        </div>

        <div className="p-4 rounded-md bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2.5 mb-5">
          <ShieldAlert size={18} className="text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-semibold">Critical Irreversibility Warning</div>
            <p className="text-amber-200/90 leading-relaxed">
              TraceVault is strictly offline and zero-knowledge. If you lose BOTH your master
              password and this recovery key, your encrypted database, original archives, and media
              are permanently and mathematically unrecoverable. Store this key offline (paper or
              hardware password manager).
            </p>
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#090c11] border border-[#2a3548] mb-4">
          <div className="text-[11px] uppercase tracking-wider text-[#64748b] mb-2">
            TraceVault 256-Bit Recovery Key
          </div>
          <div className="font-mono-code text-sm text-blue-300 break-all select-all leading-relaxed">
            {recoveryKey || 'Recovery key unavailable in session.'}
          </div>
          <div className="mt-3 flex items-center justify-between">
            <span className="text-[11px] text-[#64748b]">
              Vault Location: {pendingRecovery?.vault_root ?? 'Local AppData'}
            </span>
            <button
              type="button"
              onClick={() => void handleCopy()}
              disabled={!recoveryKey}
              className="tv-btn-secondary text-xs inline-flex items-center gap-1.5 py-1.5 px-3"
            >
              {copied ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
              {copied ? 'Copied' : 'Copy Key'}
            </button>
          </div>
        </div>

        <label className="flex items-start gap-2.5 p-3.5 rounded bg-[#131924] border border-[#232c3b] cursor-pointer mb-6">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
            className="mt-0.5 accent-blue-500"
          />
          <span className="text-xs text-[#e6ebf2] leading-relaxed">
            I confirm that I have securely recorded my recovery key offline and understand that
            losing both my master password and recovery key will permanently lock my archived
            evidence.
          </span>
        </label>

        <div className="flex justify-end">
          <button
            type="button"
            disabled={!confirmed}
            onClick={handleContinue}
            className="tv-btn-primary inline-flex items-center gap-2 px-5 py-2.5"
          >
            Enter Encrypted Vault
            <ArrowRight size={16} />
          </button>
        </div>
      </div>
    </div>
  );
};
