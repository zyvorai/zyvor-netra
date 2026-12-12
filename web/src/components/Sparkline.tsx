// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useId } from 'react';

// A small inline-SVG trend line, no npm dependency — reagraph (the only
// chart lib in this repo) is a force-directed graph library, the wrong
// tool for a fixed sequence of points. Kept deliberately minimal: last N
// values, no axes/labels/tooltips.
export type SparkScale = 'zero' | 'fit';

/**
 * The value range the line is drawn against. `zero` (the default) always starts at 0, which is honest
 * for counters but makes a steady rate such as 9,800 to 10,200 look flat. `fit` zooms to the data, but
 * never to less than 10% of the largest value, so ordinary noise is not stretched to the full height.
 * A series that never goes below zero is not drawn below it.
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

/** The polyline points for `values` in a `width` by `height` box. */
export function sparkPoints(values: number[], width: number, height: number, scale: SparkScale = 'zero'): string {
  const { lo, hi } = sparkRange(values, scale);
  return values
    .map((v, i) => `${(i / (values.length - 1)) * width},${height - ((v - lo) / (hi - lo)) * (height - 2) - 1}`)
    .join(' ');
}

export default function Sparkline({
  values,
  width = 160,
  height = 32,
  fill = false,
  scale = 'zero',
}: {
  values: number[];
  width?: number;
  height?: number;
  fill?: boolean;
  scale?: SparkScale;
}) {
  const gid = useId().replace(/:/g, '');
  if (values.length < 2) return null;
  const points = sparkPoints(values, width, height, scale);
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="sparkline" role="img" aria-label="trend">
      <defs>
        <linearGradient id={`${gid}-stroke`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="var(--chart-6)" />
          <stop offset="55%" stopColor="var(--chart-1)" />
          <stop offset="100%" stopColor="var(--chart-5)" />
        </linearGradient>
        <linearGradient id={`${gid}-fill`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--chart-1)" stopOpacity="0.28" />
          <stop offset="100%" stopColor="var(--chart-1)" stopOpacity="0" />
        </linearGradient>
      </defs>
      {fill && <polygon points={`0,${height} ${points} ${width},${height}`} fill={`url(#${gid}-fill)`} stroke="none" />}
      <polyline
        points={points}
        fill="none"
        stroke={`url(#${gid}-stroke)`}
        strokeWidth="2"
        strokeLinejoin="round"
        strokeLinecap="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
