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

export type DropReason = { name: string; count: number; share: number };

// topDropReasons sums kernel skb drop reasons across nodes and returns the
// largest `n`, most first. share is each reason's part of ALL drops (not just
// the shown ones), so the bars never overstate a reason. Zero counts, malformed
// rows and non-finite counts are ignored; a reason without a name is shown by
// its number.
export function topDropReasons(nodes: any[] | null | undefined, n = 5): { rows: DropReason[]; total: number } {
  const sums = new Map<string, number>();
  let total = 0;
  for (const node of Array.isArray(nodes) ? nodes : []) {
    for (const d of Array.isArray(node?.kernelDrops) ? node.kernelDrops : []) {
      const count = Number(d?.count);
      if (!Number.isFinite(count) || count <= 0) continue;
      const name = (typeof d?.reasonName === 'string' && d.reasonName) || `reason ${Number(d?.reason) || 0}`;
      sums.set(name, (sums.get(name) ?? 0) + count);
      total += count;
    }
  }
  const rows = [...sums.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, Math.max(0, n))
    .map(([name, count]) => ({ name, count, share: total ? count / total : 0 }));
  return { rows, total };
}
