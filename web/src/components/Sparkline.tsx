// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import '../styles/viz.css';
import { areaPath, monotonePath, pointTitle, scalePoints, trendLabel, type SparkScale } from '../lib/viz';

// A small inline-SVG trend line, no npm dependency (reagraph, the only chart lib here, is a
// force-directed graph library). Axis-free: a smooth monotone line, a low-opacity area, a dot on the
// latest value, a role=img summary of the trend, and a native tooltip (exact value and age) per sample.
export { sparkPoints, sparkRange } from '../lib/viz';
export type { SparkScale } from '../lib/viz';

export default function Sparkline({
  values,
  width = 160,
  height = 32,
  fill = true,
  scale = 'zero',
  unit = '',
  name = '',
  stepSec,
}: {
  values: number[];
  width?: number;
  height?: number;
  /** Area under the line; on by default. */
  fill?: boolean;
  scale?: SparkScale;
  /** Unit spoken and shown after the value, e.g. "packets per second". */
  unit?: string;
  /** What is plotted, prefixed to the accessible name. */
  name?: string;
  /** Seconds between samples, so tooltips can say "12s ago". */
  stepSec?: number;
}) {
  if (values.length < 2) return null;
  const pad = 4; // room for the last-value dot and its ring
  const pts = scalePoints(values, width, height, scale, pad);
  const last = pts[pts.length - 1];
  const slot = (width - 2 * pad) / (pts.length - 1);
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="viz-spark sparkline" role="img" aria-label={trendLabel(values, unit, name)}>
      {fill && <path className="viz-spark__area" d={areaPath(pts, height)} />}
      <path className="viz-spark__line" d={monotonePath(pts)} />
      <circle className="viz-spark__dot" cx={last.x} cy={last.y} r="3.5" />
      {pts.map((p, i) => (
        <rect key={i} className="viz-spark__hit" x={p.x - slot / 2} y={0} width={slot} height={height}>
          <title>{pointTitle(values[i], i, values.length, unit, stepSec)}</title>
        </rect>
      ))}
    </svg>
  );
}
