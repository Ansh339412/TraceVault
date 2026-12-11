import React, { useState } from 'react';
import { Shield, KeyRound, CheckCircle2, AlertTriangle } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { vaultApi } from '@/lib/tauri';
import { assessMasterPassword } from '@/lib/format';
import { useVault } from '@/state/VaultContext';

export const SecuritySettingsPage: React.FC = () => {
  const { status, refreshStatus } = useVault();
  const [autoLockMinutes, setAutoLockMinutes] = useState(status?.auto_lock_minutes ?? 15);
  const [enableDpapi, setEnableDpapi] = useState(status?.dpapi_enabled ?? false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [rotateRecovery, setRotateRecovery] = useState(false);
  const [newRecoveryKey, setNewRecoveryKey] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const pwCheck = assessMasterPassword(newPassword);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    setErr(null);
    try {
      await vaultApi.updateSecuritySettings(autoLockMinutes, enableDpapi);
      await refreshStatus();
      setMsg('Security settings saved and recorded in audit log.');
    } catch (error) {
      setErr(String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwCheck.valid || !currentPassword) return;
    setBusy(true);
    setMsg(null);
    setErr(null);
    setNewRecoveryKey(null);
    try {
      const rec = await vaultApi.rotateVaultCredentials(
        currentPassword,
        newPassword,
        rotateRecovery
      );
      setCurrentPassword('');
      setNewPassword('');
      if (rec) setNewRecoveryKey(rec);
      await refreshStatus();
      setMsg('Vault key-wrapping credentials rotated successfully.');
    } catch (error) {
      setErr(String(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Security Settings"
      subtitle="Inactivity locking, optional Windows DPAPI wrapping for scheduled jobs, and cryptographic credential rotation"
    >
      {msg && (
        <div className="mb-4 p-3 rounded bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 size={15} /> {msg}
        </div>
      )}
      {err && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle size={15} /> {err}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleSaveSettings} className="tv-panel p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#e6ebf2]">
            <Shield size={16} className="text-blue-400" /> Session & OS Protection
          </div>

          <div>
            <label className="block text-xs text-[#93a1b5] mb-1">
              Automatic Inactivity Lock (Minutes)
            </label>
            <input
              type="number"
              min={1}
              max={240}
              value={autoLockMinutes}
              onChange={(e) => setAutoLockMinutes(Math.max(1, Number(e.target.value) || 15))}
              className="tv-input w-40"
            />
          </div>

          <label className="flex items-start gap-2.5 p-3 rounded bg-[#0d1118] border border-[#232c3b] cursor-pointer">
            <input
              type="checkbox"
              checked={enableDpapi}
              onChange={(e) => setEnableDpapi(e.target.checked)}
              className="mt-0.5 accent-blue-500"
            />
            <div className="text-xs">
              <div className="font-medium text-[#e6ebf2]">
                Enable Optional Windows DPAPI Key Wrapping
              </div>
              <p className="text-[#64748b] mt-0.5 leading-relaxed">
                Uses Windows CryptProtectData scoped to your Windows user account so unattended
                Windows Task Scheduler jobs can run without opening the UI. Never replaces your
                master password or offline recovery key.
              </p>
            </div>
          </label>

          <button type="submit" disabled={busy} className="tv-btn-primary text-xs">
            Save Security Policy
          </button>
        </form>

        <form onSubmit={handleRotate} className="tv-panel p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#e6ebf2]">
            <KeyRound size={16} className="text-blue-400" /> Master Password & Recovery Key Rotation
          </div>
          <div className="text-xs text-[#64748b]">
            Current Key Version: <span className="font-mono-code text-[#e6ebf2]">v{status?.key_version ?? 1}</span>
          </div>

          <div>
            <label className="block text-xs text-[#93a1b5] mb-1">Current Master Password</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="tv-input w-full"
              required
            />
          </div>
          <div>
            <label className="block text-xs text-[#93a1b5] mb-1">
              New Master Password ({pwCheck.label})
            </label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="tv-input w-full"
              required
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-[#e6ebf2] cursor-pointer">
            <input
              type="checkbox"
              checked={rotateRecovery}
              onChange={(e) => setRotateRecovery(e.target.checked)}
              className="accent-blue-500"
            />
            Also generate a fresh 256-bit offline recovery key (invalidates previous recovery key)
          </label>

          {newRecoveryKey && (
            <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 space-y-1">
              <div className="text-xs font-semibold text-amber-200">
                New Recovery Key — Record Offline Immediately:
              </div>
              <div className="font-mono-code text-xs text-blue-300 break-all select-all">
                {newRecoveryKey}
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={busy || !pwCheck.valid || !currentPassword}
            className="tv-btn-primary text-xs"
          >
            Rotate Credentials
          </button>
        </form>
      </div>
    </AppShell>
  );
};
