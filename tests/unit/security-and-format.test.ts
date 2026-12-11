import { describe, expect, it } from 'vitest';
import { assessMasterPassword, formatBytes, formatShortHash, formatTimestamp } from '@/lib/format';

describe('TraceVault Security & Formatting Helpers', () => {
  it('rejects weak passwords and accepts hardened master passwords', () => {
    expect(assessMasterPassword('short1!').valid).toBe(false);
    expect(assessMasterPassword('alllowercaseletters').valid).toBe(false);
    expect(assessMasterPassword('TraceVault#2026!Strong').valid).toBe(true);
    expect(assessMasterPassword('TraceVault#2026!Strong').score).toBe(4);
  });

  it('formats byte sizes deterministically', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1.00 KB');
    expect(formatBytes(1024 * 1024)).toBe('1.00 MB');
  });

  it('truncates SHA-256 fingerprints cleanly', () => {
    const sha = 'a'.repeat(64);
    expect(formatShortHash(sha, 8)).toBe('aaaaaaaa…aaaaaaaa');
    expect(formatShortHash(null)).toBe('—');
  });

  it('formats ISO timestamps in a target timezone without throwing', () => {
    const out = formatTimestamp('2024-05-12T14:30:00Z', 'UTC');
    expect(out).toContain('2024');
    expect(formatTimestamp(null)).toBe('—');
  });
});
