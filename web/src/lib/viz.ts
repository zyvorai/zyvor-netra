// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Pure helpers behind the console's small visualizations: scaling, a monotone
// smooth path, trend summarization and the accessible text. No DOM here.

export type SparkScale = 'zero' | 'fit';
export type Trend = 'rising' | 'falling' | 'steady';

export type Pt = { x: number; y: number };

/**
 * The value range a series is drawn against. `zero` always starts at 0 (honest for counters);
 * `fit` zooms to the data but never to less than 10% of the largest value, and a series that never
 * goes below zero is not drawn below it.
 */
export function sparkRange(values: number[], scale: SparkScale = 'zero'): { lo: number; hi: number } {
  const max = Math.max(...values, 0.0001);
  if (scale === 'zero') return { lo: 0, hi: max };
  const min = Math.min(...values);
  const span = Math.max(max - min, Math.abs(max) * 0.1, 0.0001);
  let lo = (min + max) / 2 - span / 2;
  if (min >= 0 && lo < 0) lo = 0;
  return { lo, hi: lo + span };
}

/** Plot coordinates for `values` in a width by height box, with `pad` px kept clear on every side. */
export function scalePoints(values: number[], width: number, height: number, scale: SparkScale = 'zero', pad = 1): Pt[] {
  const { lo, hi } = sparkRange(values, scale);
  const n = values.length;
  return values.map((v, i) => ({
    x: n > 1 ? pad + (i / (n - 1)) * (width - 2 * pad) : width / 2,
    y: height - pad - ((v - lo) / (hi - lo)) * (height - 2 * pad),
  }));
}

/** The straight-line polyline points string for `values` (kept for the zero/fit drawing contract). */
export function sparkPoints(values: number[], width: number, height: number, scale: SparkScale = 'zero'): string {
  const { lo, hi } = sparkRange(values, scale);
  return values
    .map((v, i) => `${(i / (values.length - 1)) * width},${height - ((v - lo) / (hi - lo)) * (height - 2) - 1}`)
    .join(' ');
}

const r = (n: number) => Math.round(n * 100) / 100;

/**
 * A smooth SVG path through `pts` using monotone cubic interpolation (Fritsch-Carlson), so the curve
 * never overshoots a data point: a peak stays a peak and a flat run stays flat.
 */
export function monotonePath(pts: Pt[]): string {
  const n = pts.length;
  if (n === 0) return '';
  if (n === 1) return `M${r(pts[0].x)},${r(pts[0].y)}`;
  const dx: number[] = [];
  const slope: number[] = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(pts[i + 1].x - pts[i].x);
    slope.push(dx[i] === 0 ? 0 : (pts[i + 1].y - pts[i].y) / dx[i]);
  }
  const m: number[] = [slope[0]];
  for (let i = 1; i < n - 1; i++) m.push(slope[i - 1] * slope[i] <= 0 ? 0 : (slope[i - 1] + slope[i]) / 2);
  m.push(slope[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    if (slope[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
      continue;
    }
    const a = m[i] / slope[i];
    const b = m[i + 1] / slope[i];
    const h = Math.hypot(a, b);
    if (h > 3) {
      m[i] = (3 * a * slope[i]) / h;
      m[i + 1] = (3 * b * slope[i]) / h;
    }
  }
  let d = `M${r(pts[0].x)},${r(pts[0].y)}`;
  for (let i = 0; i < n - 1; i++) {
    const w = dx[i] / 3;
    d += `C${r(pts[i].x + w)},${r(pts[i].y + m[i] * w)} ${r(pts[i + 1].x - w)},${r(pts[i + 1].y - m[i + 1] * w)} ${r(pts[i + 1].x)},${r(pts[i + 1].y)}`;
  }
  return d;
}

/** The line path closed down to the baseline, for the low-opacity area fill. */
export function areaPath(pts: Pt[], baseline: number): string {
  if (pts.length < 2) return '';
  const last = pts[pts.length - 1];
  return `${monotonePath(pts)}L${r(last.x)},${r(baseline)}L${r(pts[0].x)},${r(baseline)}Z`;
}

const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;

/**
 * Rising, falling or steady: the mean of the last third against the mean of the first third. A
 * change under 5% of the larger of the two (or of the series range when both are near zero) is steady.
 */
export function summarizeTrend(values: number[]): Trend {
  const v = values.filter((x) => Number.isFinite(x));
  if (v.length < 2) return 'steady';
  const k = Math.max(1, Math.floor(v.length / 3));
  const first = mean(v.slice(0, k));
  const last = mean(v.slice(-k));
  const scale = Math.max(Math.abs(first), Math.abs(last), 1e-9);
  const delta = last - first;
  return Math.abs(delta) < 0.05 * scale ? 'steady' : delta > 0 ? 'rising' : 'falling';
}

/** A number with grouped digits and at most one decimal below 100; the exact figure a tooltip shows. */
export function formatExact(n: number): string {
  if (!Number.isFinite(n)) return 'no value';
  const abs = Math.abs(n);
  const digits = abs >= 100 || Number.isInteger(n) ? 0 : abs >= 10 ? 1 : 2;
  return n.toLocaleString('en-US', { maximumFractionDigits: digits });
}

/** The accessible name of a trend graphic, e.g. "rising, now 1,200 packets per second". */
export function trendLabel(values: number[], unit = '', name = ''): string {
  const v = values.filter((x) => Number.isFinite(x));
  const prefix = name ? `${name}: ` : '';
  if (!v.length) return `${prefix}no data yet`;
  const now = formatExact(v[v.length - 1]);
  return `${prefix}${summarizeTrend(v)}, now ${now}${unit ? ' ' + unit : ''}`;
}

/** How long before the newest sample point `index` of `count` was taken, when samples are `stepSec` apart. */
export function sampleAge(index: number, count: number, stepSec?: number): string {
  const back = count - 1 - index;
  if (back === 0) return 'latest';
  if (!stepSec || stepSec <= 0) return `${back} sample${back === 1 ? '' : 's'} ago`;
  const s = Math.round(back * stepSec);
  return s < 120 ? `${s}s ago` : `${Math.round(s / 60)}m ago`;
}

/** Tooltip text for one sample: the exact value and when. */
export function pointTitle(value: number, index: number, count: number, unit = '', stepSec?: number): string {
  return `${formatExact(value)}${unit ? ' ' + unit : ''} · ${sampleAge(index, count, stepSec)}`;
}

/** Fill fraction 0..1 of a value against a full-scale maximum; non-finite input is 0. */
export function meterFraction(value: number, max: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(max) || max <= 0) return 0;
  return Math.min(1, Math.max(0, value / max));
}
