// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export type TrendDir = 'up' | 'down' | 'flat';
export type Trend = { dir: TrendDir; pct: number; arrow: string; label: string };

const ARROWS: Record<TrendDir, string> = { up: '▲', down: '▼', flat: '▬' };

function mean(v: number[]): number {
  return v.reduce((a, b) => a + b, 0) / v.length;
}

/**
 * Direction of a series: the mean of its newest third against the mean of its oldest third.
 * Needs at least 6 finite samples; changes under `deadband` (default 5%) read as flat so
 * ordinary noise does not flicker an arrow. Returns undefined when there is not enough data.
 */
export function trendOf(series: number[] | undefined, deadband = 0.05): Trend | undefined {
  const v = (series || []).filter((n) => Number.isFinite(n));
  if (v.length < 6) return undefined;
  const k = Math.floor(v.length / 3);
  const old = mean(v.slice(0, k));
  const cur = mean(v.slice(-k));
  if (old === 0 && cur === 0) return { dir: 'flat', pct: 0, arrow: ARROWS.flat, label: 'steady' };
  const base = Math.max(Math.abs(old), 1e-9);
  const pct = ((cur - old) / base) * 100;
  // A jump from zero has no meaningful percentage; report it as a rise.
  const capped = Math.max(-999, Math.min(999, pct));
  const dir: TrendDir = Math.abs(cur - old) / base < deadband ? 'flat' : cur > old ? 'up' : 'down';
  const label = dir === 'flat' ? 'steady' : `${dir === 'up' ? 'up' : 'down'} ${Math.round(Math.abs(capped))}%`;
  return { dir, pct: dir === 'flat' ? 0 : capped, arrow: ARROWS[dir], label };
}

/** Text for the screen-reader live region: changes only when the state does, never per tick. */
export function liveStatusText(state: 'live' | 'stale' | 'idle', intervalSec: number): string {
  if (state === 'live') return `Live, refreshing every ${intervalSec} seconds`;
  if (state === 'stale') return 'Updates delayed, retrying';
  return 'Loading';
}
