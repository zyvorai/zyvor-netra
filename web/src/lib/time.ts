// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** Accepts an ISO string, epoch milliseconds or a Date; undefined when it is not a usable time. */
export function toDate(value: string | number | Date | null | undefined): Date | undefined {
  if (value === null || value === undefined || value === '') return undefined;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isFinite(d.getTime()) ? d : undefined;
}

/** "just now", "42s ago", "5m ago", "3h ago", "2d ago"; "in 5m" for the future. Older than 30 days falls back to the date. */
export function relativeTime(value: string | number | Date | null | undefined, now: number = Date.now()): string {
  const d = toDate(value);
  if (!d) return '—';
  const diff = Math.round((now - d.getTime()) / 1000);
  const abs = Math.abs(diff);
  const unit = abs < 60 ? [abs, 's'] : abs < 3600 ? [Math.floor(abs / 60), 'm'] : abs < 86400 ? [Math.floor(abs / 3600), 'h'] : [Math.floor(abs / 86400), 'd'];
  if (abs < 5) return 'just now';
  if (abs >= 30 * 86400) return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  const text = `${unit[0]}${unit[1]}`;
  return diff >= 0 ? `${text} ago` : `in ${text}`;
}

/** The exact local time with its zone, for a tooltip. */
export function absoluteTime(value: string | number | Date | null | undefined): string {
  const d = toDate(value);
  if (!d) return '';
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) + ' (' + d.toISOString() + ')';
}

/** A length of time as "42s", "5m" or "1.5h"; each unit rounds down so 3599s is "59m", not "60m". */
export function shortDuration(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) return '—';
  if (sec < 60) return `${Math.floor(sec)}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m`;
  return `${(Math.floor(sec / 360) / 10).toFixed(1)}h`;
}
