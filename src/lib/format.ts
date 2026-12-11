export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function formatTimestamp(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  try {
    return new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      timeZone: timeZone || undefined,
      timeZoneName: 'short',
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function formatShortHash(hash: string | null | undefined, len = 14): string {
  if (!hash) return '—';
  if (hash.length <= len * 2) return hash;
  return `${hash.slice(0, len)}…${hash.slice(-8)}`;
}

export interface PasswordAssessment {
  score: number; // 0..4
  label: string;
  valid: boolean;
  requirements: { label: string; met: boolean }[];
}

export function assessMasterPassword(password: string): PasswordAssessment {
  const minLen = password.length >= 12;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const categories = [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;
  const valid = minLen && categories >= 3;

  let score = 0;
  if (password.length >= 8) score += 1;
  if (minLen) score += 1;
  if (categories >= 3) score += 1;
  if (password.length >= 16 && categories === 4) score += 1;

  const labels = ['Weak', 'Insufficient', 'Fair', 'Strong', 'Hardened'];
  return {
    score,
    label: labels[score] ?? 'Weak',
    valid,
    requirements: [
      { label: 'At least 12 characters', met: minLen },
      { label: 'Uppercase letter (A-Z)', met: hasUpper },
      { label: 'Lowercase letter (a-z)', met: hasLower },
      { label: 'Number (0-9)', met: hasDigit },
      { label: 'Special symbol (!@#$...)', met: hasSymbol },
    ],
  };
}
