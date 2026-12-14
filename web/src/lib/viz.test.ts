// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { areaPath, formatExact, meterFraction, monotonePath, pointTitle, sampleAge, scalePoints, summarizeTrend, trendLabel } from './viz';

describe('scalePoints', () => {
  it('maps the largest value to the top and zero to the bottom, inside the padding', () => {
    const p = scalePoints([0, 10], 100, 32);
    expect(p[0]).toEqual({ x: 1, y: 31 });
    expect(p[1]).toEqual({ x: 99, y: 1 });
  });
  it('centres a single point', () => {
    expect(scalePoints([5], 100, 32)[0].x).toBe(50);
  });
});

describe('monotonePath', () => {
  it('is empty, a move, or a cubic chain', () => {
    expect(monotonePath([])).toBe('');
    expect(monotonePath([{ x: 1, y: 2 }])).toBe('M1,2');
    const d = monotonePath(scalePoints([1, 5, 2, 8], 100, 32));
    expect(d.startsWith('M')).toBe(true);
    expect(d.match(/C/g)).toHaveLength(3);
  });
  it('never overshoots: control-point y stays within the neighbouring data y', () => {
    const pts = scalePoints([0, 10, 10, 0], 90, 30, 'zero', 0);
    const nums = monotonePath(pts).replace(/[MC]/g, ' ').trim().split(/[\s,]+/).map(Number);
    for (let i = 1; i < nums.length; i += 2) {
      expect(nums[i]).toBeGreaterThanOrEqual(0);
      expect(nums[i]).toBeLessThanOrEqual(30);
    }
  });
  it('keeps a flat run flat', () => {
    const d = monotonePath([{ x: 0, y: 5 }, { x: 10, y: 5 }, { x: 20, y: 5 }]);
    expect(d.match(/,5/g)!.length).toBeGreaterThanOrEqual(6);
    expect(d).not.toContain('NaN');
  });
  it('closes the area to the baseline', () => {
    const a = areaPath(scalePoints([1, 2, 3], 60, 20), 20);
    expect(a.endsWith('Z')).toBe(true);
    expect(a).toContain('L59,20');
    expect(areaPath([{ x: 0, y: 0 }], 20)).toBe('');
  });
});

describe('summarizeTrend', () => {
  it('classifies direction', () => {
    expect(summarizeTrend([1, 2, 3, 6, 8, 10])).toBe('rising');
    expect(summarizeTrend([10, 8, 6, 3, 2, 1])).toBe('falling');
    expect(summarizeTrend([100, 101, 99, 100, 102, 100])).toBe('steady');
  });
  it('treats short, empty and all-zero series as steady', () => {
    expect(summarizeTrend([])).toBe('steady');
    expect(summarizeTrend([4])).toBe('steady');
    expect(summarizeTrend([0, 0, 0])).toBe('steady');
  });
});

describe('labels', () => {
  it('formats the exact value', () => {
    expect(formatExact(1200)).toBe('1,200');
    expect(formatExact(3.456)).toBe('3.46');
    expect(formatExact(NaN)).toBe('no value');
  });
  it('writes the aria label', () => {
    expect(trendLabel([100, 400, 800, 1200], 'packets per second')).toBe('rising, now 1,200 packets per second');
    expect(trendLabel([5, 5, 5], '', 'Health')).toBe('Health: steady, now 5');
    expect(trendLabel([])).toBe('no data yet');
  });
  it('dates samples', () => {
    expect(sampleAge(4, 5)).toBe('latest');
    expect(sampleAge(3, 5)).toBe('1 sample ago');
    expect(sampleAge(0, 5)).toBe('4 samples ago');
    expect(sampleAge(0, 31, 2)).toBe('60s ago');
    expect(sampleAge(0, 91, 2)).toBe('3m ago');
    expect(pointTitle(1200, 0, 3, 'pkt/s', 1)).toBe('1,200 pkt/s · 2s ago');
  });
});

describe('meterFraction', () => {
  it('clamps and guards', () => {
    expect(meterFraction(5, 10)).toBe(0.5);
    expect(meterFraction(50, 10)).toBe(1);
    expect(meterFraction(-1, 10)).toBe(0);
    expect(meterFraction(1, 0)).toBe(0);
    expect(meterFraction(NaN, 10)).toBe(0);
  });
});
