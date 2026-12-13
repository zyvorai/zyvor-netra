// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { compact } from '../components/kit/format';
import type { Tone } from '../components/kit/tone';

// figureText is how a big number is shown in an Overview figure tile. A seven
// digit count does not fit a quarter-width tile and used to break across two
// lines ("1,807,7" over "20"), so from a million up it is shortened (1.8M).
// The full value stays available as the tile's title.
export function figureText(n: number): { text: string; full: string } {
  const full = Math.round(n).toLocaleString();
  return { text: Math.abs(n) >= 1e6 ? compact(n) : full, full };
}

// ringArc turns a 0-100 score into the stroke-dasharray of a ring with the
// given radius. Out-of-range or non-finite scores are clamped, not drawn wrong.
export function ringArc(score: number, r: number): { dash: string; pct: number } {
  const pct = Number.isFinite(score) ? Math.min(100, Math.max(0, score)) : 0;
  const c = 2 * Math.PI * r;
  return { dash: `${((pct / 100) * c).toFixed(2)} ${c.toFixed(2)}`, pct };
}

// scoreTone maps a health score to the tone the rest of the page uses.
export function scoreTone(score: number | null | undefined): Tone {
  if (score == null || !Number.isFinite(score)) return 'idle';
  if (score >= 80) return 'ok';
  if (score >= 50) return 'warn';
  return 'bad';
}
