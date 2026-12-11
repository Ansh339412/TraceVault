import React from 'react';
import { Shield, Lock, FileCheck2, HardDrive, ArrowRight, EyeOff, AlertTriangle } from 'lucide-react';
import { isTauriRuntime } from '@/lib/tauri';
import { useVault } from '@/state/VaultContext';

export const OnboardingPage: React.FC = () => {
  const { navigate } = useVault();
  const inDesktopApp = isTauriRuntime();

  const pillars = [
    {
      icon: <Lock size={18} className="text-blue-400" />,
      title: 'Zero-Knowledge Local Encryption',
      desc: 'Argon2id key derivation, XChaCha20-Poly1305 authenticated file encryption, and SQLCipher database encryption. Zero telemetry or cloud sync.',
    },
    {
      icon: <FileCheck2 size={18} className="text-blue-400" />,
      title: 'Original Evidence Preservation',
      desc: 'Official WhatsApp and Instagram exports are stored byte-for-byte in encrypted storage with SHA-256 fingerprints and Ed25519-signed manifests.',
    },
    {
      icon: <EyeOff size={18} className="text-blue-400" />,
      title: 'No Account Passwords or Scraping',
      desc: 'TraceVault never asks for your WhatsApp or Instagram login credentials, cookies, or session tokens. Only user-provided official exports are processed.',
    },
    {
      icon: <HardDrive size={18} className="text-blue-400" />,
      title: 'Offline Search & Verifiable Reports',
      desc: 'Encrypted SQLite FTS5 full-text search, chronological timelines, encrypted backups with restore testing, and formal PDF evidence reports.',
    },
  ];

  return (
    <div className="min-h-screen bg-[#0b0e13] flex items-center justify-center p-8">
      <div className="max-w-3xl w-full">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-lg bg-blue-500/15 border border-blue-500/35 flex items-center justify-center text-blue-400">
            <Shield size={24} />
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#e6ebf2]">
              Welcome to TraceVault
            </h1>
            <p className="text-sm text-[#93a1b5]">
              Personal Communication Archive & Digital Evidence Preservation System
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">
          {pillars.map((p) => (
            <div key={p.title} className="tv-panel p-5">
              <div className="flex items-center gap-2.5 mb-2">
                {p.icon}
                <h2 className="text-sm font-semibold text-[#e6ebf2]">{p.title}</h2>
              </div>
              <p className="text-xs text-[#93a1b5] leading-relaxed">{p.desc}</p>
            </div>
          ))}
        </div>

        {!inDesktopApp && (
          <div className="p-4 rounded-md bg-amber-500/10 border border-amber-500/35 text-xs text-amber-200 flex items-start gap-2.5 mb-5">
            <AlertTriangle size={16} className="text-amber-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold mb-0.5">Web Browser Preview Detected (localhost:1420)</div>
              <p className="opacity-90 leading-relaxed">
                You are viewing the Vite dev URL in a standard web browser where the native Rust
                SQLCipher &amp; Argon2id backend is not attached. Please switch to the open{' '}
                <strong>TraceVault</strong> Windows desktop application window on your taskbar.
              </p>
            </div>
          </div>
        )}

        <div className="tv-panel p-5 mb-6 border-blue-500/25 bg-[#111722]">
          <div className="text-xs font-semibold text-blue-300 uppercase tracking-wider mb-1">
            First-Time Vault Initialization
          </div>
          <p className="text-xs text-[#93a1b5] leading-relaxed">
            You will create a strong master password to protect your local vault master key and
            receive a 256-bit offline recovery key. Neither credential can be recovered by anyone if
            both are lost.
          </p>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-xs font-mono-code text-[#64748b]">
            OFFLINE-FIRST · WINDOWS 11 DESKTOP · PRIVACY FIRST
          </span>
          <button
            type="button"
            onClick={() => navigate('setup-password')}
            className="tv-btn-primary inline-flex items-center gap-2 px-5 py-2.5"
          >
            Initialize New Encrypted Vault
            <ArrowRight size={16} />
          </button>
        </div>
      </div>
    </div>
  );
};
