import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { isTauriRuntime, vaultApi } from '@/lib/tauri';
import type { PageId, VaultInitResult, VaultStatus } from '@/types/vault';

interface VaultContextValue {
  status: VaultStatus | null;
  loading: boolean;
  error: string | null;
  page: PageId;
  selectedConversationId: string | null;
  pendingRecovery: VaultInitResult | null;
  timezone: string;
  setTimezone: (tz: string) => void;
  navigate: (page: PageId, conversationId?: string) => void;
  refreshStatus: () => Promise<void>;
  setPendingRecovery: (res: VaultInitResult | null) => void;
  lockNow: () => Promise<void>;
  clearError: () => void;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export const VaultProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState<PageId>('onboarding');
  const [selectedConversationId, setSelectedConversationId] = useState<string | null>(null);
  const [pendingRecovery, setPendingRecovery] = useState<VaultInitResult | null>(null);
  const [timezone, setTimezone] = useState<string>('UTC');

  const lastActivityRef = useRef<number>(Date.now());

  const refreshStatus = useCallback(async () => {
    try {
      if (!isTauriRuntime()) {
        setStatus({
          initialized: false,
          unlocked: false,
          vault_root: 'Tauri Desktop Runtime Required',
          auto_lock_minutes: 15,
          failed_attempts: 0,
          lockout_until_epoch: null,
          dpapi_enabled: false,
          key_version: 0,
        });
        setPage('onboarding');
        setLoading(false);
        return;
      }
      const st = await vaultApi.getVaultStatus();
      setStatus(st);
      if (!st.initialized) {
        setPage((prev) =>
          prev === 'setup-password' || prev === 'recovery-key' ? prev : 'onboarding'
        );
      } else if (!st.unlocked) {
        setPage('unlock');
      } else {
        setPage((prev) =>
          prev === 'onboarding' || prev === 'setup-password' || prev === 'unlock'
            ? 'dashboard'
            : prev
        );
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const lockNow = useCallback(async () => {
    if (isTauriRuntime()) {
      await vaultApi.lockVault();
    }
    setPendingRecovery(null);
    await refreshStatus();
    setPage('unlock');
  }, [refreshStatus]);

  // Automatic inactivity locking
  useEffect(() => {
    if (!status?.unlocked) return;

    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));

    const timer = window.setInterval(() => {
      const limitMs = Math.max(1, status.auto_lock_minutes) * 60_000;
      if (Date.now() - lastActivityRef.current >= limitMs) {
        void lockNow();
      }
    }, 10_000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, bump));
      window.clearInterval(timer);
    };
  }, [status?.unlocked, status?.auto_lock_minutes, lockNow]);

  const navigate = useCallback((nextPage: PageId, conversationId?: string) => {
    if (conversationId !== undefined) {
      setSelectedConversationId(conversationId);
    }
    setPage(nextPage);
  }, []);

  return (
    <VaultContext.Provider
      value={{
        status,
        loading,
        error,
        page,
        selectedConversationId,
        pendingRecovery,
        timezone,
        setTimezone,
        navigate,
        refreshStatus,
        setPendingRecovery,
        lockNow,
        clearError: () => setError(null),
      }}
    >
      {children}
    </VaultContext.Provider>
  );
};

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault must be used within VaultProvider');
  return ctx;
}
