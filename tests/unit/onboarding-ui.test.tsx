import { describe, expect, it } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { App } from '@/App';

describe('TraceVault Onboarding & Password Setup UI', () => {
  it('renders onboarding screen and transitions to master password setup', async () => {
    render(<App />);
    expect(await screen.findByText(/Welcome to TraceVault/i)).toBeInTheDocument();
    expect(screen.getByText(/No Account Passwords or Scraping/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Initialize New Encrypted Vault/i }));
    expect(await screen.findByText(/Create Master Password/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Create Vault & Generate Recovery Key/i })).toBeDisabled();
  });
});
