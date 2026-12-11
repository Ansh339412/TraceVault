import React, { useState } from 'react';
import { Shield, CheckCircle2, Circle, AlertTriangle, ArrowLeft, KeyRound } from 'lucide-react';
import { assessMasterPassword } from '@/lib/format';
import { vaultApi } from '@/lib/tauri';
import { useVault } from '@/state/VaultContext';

export const MasterPasswordSetupPage: React.FC = () => {
  const { navigate, setPendingRecovery, refreshStatus } = useVault();
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const assessment = assessMasterPassword(password);
  const passwordsMatch = password.length > 0 && password === confirm;
  const canSubmit = assessment.valid && passwordsMatch && !submitting;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    try {
      const initResult = await vaultApi.initializeVault(password);
      setPendingRecovery(initResult);
      setPassword('');
      setConfirm('');
      await refreshStatus();
      navigate('recovery-key');
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0b0e13] flex items-center justify-center p-8">
      <div className="max-w-lg w-full tv-panel p-7">
        <button
          type="button"
          onClick={() => navigate('onboarding')}
          className="text-xs text-[#93a1b5] hover:text-[#e6ebf2] inline-flex items-center gap-1.5 mb-5 cursor-pointer"
        >
          <ArrowLeft size={14} />
          Back to Overview
        </button>

        <div className="flex items-center gap-3 mb-2">
          <div className="w-9 h-9 rounded-lg bg-blue-500/15 border border-blue-500/35 flex items-center justify-center text-blue-400">
            <KeyRound size={18} />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-[#e6ebf2]">Create Master Password</h1>
            <p className="text-xs text-[#93a1b5]">
              Derives your Argon2id key-encryption key (64 MiB, 3 iterations)
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
              Master Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter at least 12 characters"
              autoComplete="new-password"
              className="tv-input w-full"
              required
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-[#64748b]">Strength</span>
              <span
                className={`font-medium ${
                  assessment.score >= 3
                    ? 'text-emerald-400'
                    : assessment.score === 2
                    ? 'text-amber-400'
                    : 'text-red-400'
                }`}
              >
                {assessment.label}
              </span>
            </div>
            <div className="grid grid-cols-4 gap-1.5">
              {[1, 2, 3, 4].map((lvl) => (
                <div
                  key={lvl}
                  className={`h-1.5 rounded-full transition-colors ${
                    assessment.score >= lvl
                      ? assessment.score >= 3
                        ? 'bg-emerald-500'
                        : 'bg-amber-500'
                      : 'bg-[#1e2636]'
                  }`}
                />
              ))}
            </div>
            <div className="grid grid-cols-1 gap-1 pt-2">
              {assessment.requirements.map((req) => (
                <div key={req.label} className="flex items-center gap-2 text-xs">
                  {req.met ? (
                    <CheckCircle2 size={13} className="text-emerald-400 shrink-0" />
                  ) : (
                    <Circle size={13} className="text-[#475569] shrink-0" />
                  )}
                  <span className={req.met ? 'text-[#e6ebf2]' : 'text-[#64748b]'}>{req.label}</span>
                </div>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#93a1b5] mb-1.5">
              Confirm Master Password
            </label>
            <input
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="Re-enter master password"
              autoComplete="new-password"
              className="tv-input w-full"
              required
            />
            {confirm.length > 0 && !passwordsMatch && (
              <p className="text-xs text-red-400 mt-1">Passwords do not match.</p>
            )}
          </div>

          {error && (
            <div className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300 flex items-start gap-2">
              <AlertTriangle size={15} className="shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="p-3 rounded bg-[#141a24] border border-[#232c3b] text-xs text-[#93a1b5] flex items-start gap-2">
            <Shield size={15} className="text-blue-400 shrink-0 mt-0.5" />
            <span>
              Your master password is never stored on disk. A random 256-bit Vault Master Key is
              generated locally and wrapped with Argon2id + XChaCha20-Poly1305.
            </span>
          </div>

          <button type="submit" disabled={!canSubmit} className="tv-btn-primary w-full py-2.5">
            {submitting ? 'Generating Vault Keys & Encrypted DB...' : 'Create Vault & Generate Recovery Key'}
          </button>
        </form>
      </div>
    </div>
  );
};
