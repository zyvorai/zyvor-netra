// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { figureText, ringArc, scoreTone } from './figures';

describe('figureText', () => {
  it('keeps numbers below a million whole, with separators', () => {
    expect(figureText(688)).toEqual({ text: '688', full: '688' });
    expect(figureText(30763).text).toBe('30,763');
    expect(figureText(999999).text).toBe('999,999');
  });
  it('shortens a million and over, and keeps the full value', () => {
    expect(figureText(1807720)).toEqual({ text: '1.8M', full: '1,807,720' });
    expect(figureText(2_500_000_000).text).toBe('2.5B');
  });
});

describe('ringArc', () => {
  it('fills in proportion to the score', () => {
    const c = 2 * Math.PI * 40;
    expect(ringArc(100, 40).dash.split(' ')[0]).toBe(c.toFixed(2));
    expect(ringArc(0, 40).dash.split(' ')[0]).toBe('0.00');
    expect(Number(ringArc(50, 40).dash.split(' ')[0])).toBeCloseTo(c / 2, 1);
  });
  it('clamps rather than drawing past the ring', () => {
    expect(ringArc(250, 40).pct).toBe(100);
    expect(ringArc(-5, 40).pct).toBe(0);
    expect(ringArc(NaN, 40).pct).toBe(0);
  });
});

describe('scoreTone', () => {
  it('maps bands and a missing score', () => {
    expect(scoreTone(95)).toBe('ok');
    expect(scoreTone(80)).toBe('ok');
    expect(scoreTone(60)).toBe('warn');
    expect(scoreTone(19)).toBe('bad');
    expect(scoreTone(null)).toBe('idle');
    expect(scoreTone(undefined)).toBe('idle');
  });
});

import { topDropReasons } from './figures';

describe('topDropReasons', () => {
  const nodes = [
    { kernelDrops: [{ reason: 2, reasonName: 'NO_SOCKET', count: 30 }, { reason: 5, reasonName: 'TCP_RESET', count: 10 }] },
    { kernelDrops: [{ reason: 2, reasonName: 'NO_SOCKET', count: 20 }, { reason: 9, count: 40 }] },
  ];
  it('sums across nodes, sorts, and takes a share of all drops', () => {
    const { rows, total } = topDropReasons(nodes, 5);
    expect(total).toBe(100);
    expect(rows.map((r) => [r.name, r.count])).toEqual([['NO_SOCKET', 50], ['reason 9', 40], ['TCP_RESET', 10]]);
    expect(rows[0].share).toBeCloseTo(0.5);
  });
  it('keeps the share against the full total when only some rows are shown', () => {
    const { rows, total } = topDropReasons(nodes, 1);
    expect(rows).toHaveLength(1);
    expect(total).toBe(100);
    expect(rows[0].share).toBeCloseTo(0.5);
  });
  it('ignores zero, negative, non-finite and malformed rows', () => {
    const { rows, total } = topDropReasons(
      [null, {}, { kernelDrops: 'x' }, { kernelDrops: [null, { count: 0 }, { count: -3 }, { count: NaN }, { reasonName: 'A', count: 4 }] }],
      5,
    );
    expect(total).toBe(4);
    expect(rows).toEqual([{ name: 'A', count: 4, share: 1 }]);
  });
  it('is empty for missing input', () => {
    expect(topDropReasons(undefined)).toEqual({ rows: [], total: 0 });
    expect(topDropReasons([], 3)).toEqual({ rows: [], total: 0 });
  });
});
