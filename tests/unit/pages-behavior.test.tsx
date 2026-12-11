import { describe, expect, it, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { UnlockPage } from '@/pages/UnlockPage';
import { IntegrityCenterPage } from '@/pages/IntegrityCenterPage';
import { EvidenceReportPage } from '@/pages/EvidenceReportPage';
import { VaultProvider } from '@/state/VaultContext';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'list_conversations') return [];
    if (cmd === 'get_vault_status') {
      return {
        initialized: true,
        unlocked: true,
        vault_root: 'C:\\Users\\Test\\AppData\\Local\\TraceVault',
        auto_lock_minutes: 15,
        failed_attempts: 0,
        lockout_until_epoch: null,
        dpapi_enabled: false,
        key_version: 1,
      };
    }
    return null;
  }),
}));

describe('TraceVault Critical Security & Evidence Pages', () => {
  it('supports switching between master password unlock and 256-bit recovery workflow', () => {
    render(
      <VaultProvider>
        <UnlockPage />
      </VaultProvider>
    );
    expect(screen.getByText(/Unlock TraceVault/i)).toBeInTheDocument();
    fireEvent.click(screen.getByText(/Forgot master password\? Use 256-bit Recovery Key/i));
    expect(screen.getByText(/Recover Vault Access/i)).toBeInTheDocument();
    expect(screen.getByPlaceholderText(/TVRK-XXXXXXXX/i)).toBeInTheDocument();
  });

  it('displays mandatory evidentiary scope notice on Integrity Verification Center', () => {
    render(
      <VaultProvider>
        <IntegrityCenterPage />
      </VaultProvider>
    );
    expect(
      screen.getByText(/do not prove the real-world authenticity of the original external conversation/i)
    ).toBeInTheDocument();
  });

  it('displays provenance & limitations disclaimer on Evidence Report Generator', () => {
    render(
      <VaultProvider>
        <EvidenceReportPage />
      </VaultProvider>
    );
    expect(
      screen.getByText(/never described as an independently authenticated platform record/i)
    ).toBeInTheDocument();
  });
});
