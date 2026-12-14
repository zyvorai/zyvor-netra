// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export function compact(n: number): string {
  if (!Number.isFinite(n)) return '—';
  const abs = Math.abs(n);
  // Thresholds sit just under each power so a value that rounds up carries into the next unit (999,950 is 1.0M, not 1000.0K).
  if (abs >= 999.95e6) return (n / 1e9).toFixed(1) + 'B';
  if (abs >= 999_950) return (n / 1e6).toFixed(1) + 'M';
  if (abs >= 1e4) return (n / 1e3).toFixed(1) + 'K';
  if (abs >= 100) return Math.round(n).toLocaleString();
  return n.toFixed(abs < 10 && n !== 0 && !Number.isInteger(n) ? 1 : 0);
}

/** A whole counter with its digits grouped (1,248,034), for detail grids that show the exact value. Missing or non-numeric input is 0, never NaN. */
export function count(n: unknown): string {
  const v = Number(n);
  return Number.isFinite(v) ? Math.round(v).toLocaleString() : '0';
}

/** A number to a fixed number of decimals; a missing or non-numeric value is an em dash, never a throw. */
export function fixed(n: unknown, digits: number): string {
  return typeof n === 'number' && Number.isFinite(n) ? n.toFixed(digits) : '—';
}

export function bytes(n: number): string {
  if (!Number.isFinite(n)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 999.5 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}

export function bytesRate(n: number): string {
  return Number.isFinite(n) ? bytes(n) + '/s' : '—';
}

export function msFromUs(us: number): string {
  if (!Number.isFinite(us)) return '—';
  const ms = us / 1000;
  return `${ms >= 100 ? Math.round(ms) : ms.toFixed(1)} ms`;
}

export function pct(n: number, d: number): string {
  return d ? `${((n * 100) / d).toFixed(1)}%` : '0%';
}
