import React, { useState } from 'react';
import { Shield, Lock, KeyRound, AlertTriangle } from 'lucide-react';
import { vaultApi } from '@/lib/tauri';
import { useVault } from '@/state/VaultContext';
import { assessMasterPassword } from '@/lib/format';

export const UnlockPage: React.FC = () => {
  const { status, refreshStatus, navigate } = useVault();
  const [mode, setMode] = useState<'password' | 'recovery'>('password');
  const [password, setPassword] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const newAssessment = assessMasterPassword(newPassword);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await vaultApi.unlockVault(password);
      setPassword('');
      await refreshStatus();
      navigate('dashboard');
    } catch (err) {
      setError(String(err));
      await refreshStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAssessment.valid || newPassword !== confirmNewPassword) return;
    setBusy(true);
    setError(null);
    try {
      await vaultApi.recoverVault(recoveryKey, newPassword);
      setRecoveryKey('');
      setNewPassword('');
      setConfirmNewPassword('');
      await refreshStatus();
      navigate('dashboard');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0b0e13] flex items-center justify-center p-8">
      <div className="max-w-md w-full tv-panel p-7">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-12 h-12 rounded-xl bg-blue-500/15 border border-blue-500/35 flex items-center justify-center text-blue-400 mb-3">
            <Shield size={24} />
          </div>
          <h1 className="text-lg font-semibold text-[#e6ebf2]">
            {mode === 'password' ? 'Unlock TraceVault' : 'Recover Vault Access'}
          </h1>
          <p className="text-xs text-[#93a1b5] mt-1">
            {mode === 'password'
              ? 'Enter your master password to decrypt the local SQLCipher database and key ring.'
              : 'Enter your 256-bit offline recovery key and establish a new master password.'}
          </p>
        </div>

        {mode === 'password' ? (
          <form onSubmit={handleUnlock} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
                Master Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter master password"
                autoComplete="current-password"
                className="tv-input w-full"
                required
              />
            </div>

            {status && status.failed_attempts > 0 && (
              <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded p-2.5">
                Failed attempts: {status.failed_attempts}
                {status.lockout_until_epoch && ' · Temporary rate-limit lockout active.'}
              </div>
            )}

            {error && (
              <div className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300 flex items-start gap-2">
                <AlertTriangle size={15} className="shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || !password}
              className="tv-btn-primary w-full py-2.5 inline-flex items-center justify-center gap-2"
            >
              <Lock size={15} />
              {busy ? 'Deriving Argon2id Key...' : 'Unlock Encrypted Vault'}
            </button>

            <div className="pt-2 text-center">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setMode('recovery');
                }}
                className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
              >
                Forgot master password? Use 256-bit Recovery Key
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleRecover} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
                256-Bit Recovery Key (TVRK-...)
              </label>
              <textarea
                rows={3}
                value={recoveryKey}
                onChange={(e) => setRecoveryKey(e.target.value)}
                placeholder="TVRK-XXXXXXXX-XXXXXXXX-..."
                className="tv-input w-full font-mono-code text-xs"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
                New Master Password (min 12 chars, 3+ categories)
              </label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="tv-input w-full"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
                Confirm New Master Password
              </label>
              <input
                type="password"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                className="tv-input w-full"
                required
              />
            </div>

            {error && (
              <div className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300 flex items-start gap-2">
                <AlertTriangle size={15} className="shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || !newAssessment.valid || newPassword !== confirmNewPassword}
              className="tv-btn-primary w-full py-2.5 inline-flex items-center justify-center gap-2"
            >
              <KeyRound size={15} />
              {busy ? 'Recovering & Re-Wrapping Vault...' : 'Recover Vault & Set New Password'}
            </button>

            <div className="pt-2 text-center">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setMode('password');
                }}
                className="text-xs text-[#93a1b5] hover:text-[#e6ebf2] cursor-pointer"
              >
                Back to Master Password Unlock
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
