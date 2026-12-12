// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { sparkPoints, sparkRange } from './Sparkline';

const ys = (points: string) => points.split(' ').map((p) => Number(p.split(',')[1]));

describe('sparkRange', () => {
  it('zero scale starts at 0 and ends at the largest value', () => {
    expect(sparkRange([5, 10, 7])).toEqual({ lo: 0, hi: 10 });
    expect(sparkRange([0, 0, 0])).toEqual({ lo: 0, hi: 0.0001 });
  });
  it('fit scale zooms to the data', () => {
    const { lo, hi } = sparkRange([100, 200], 'fit');
    expect(lo).toBe(100);
    expect(hi).toBe(200);
  });
  it('fit scale does not stretch noise: the span is at least 10% of the maximum', () => {
    const { lo, hi } = sparkRange([9900, 10000, 10100], 'fit');
    expect(hi - lo).toBeCloseTo(1010, 6);
  });
  it('fit scale never draws a non-negative series below zero', () => {
    const { lo } = sparkRange([0, 1, 0, 2], 'fit');
    expect(lo).toBe(0);
    expect(sparkRange([-5, 5], 'fit').lo).toBe(-5);
  });
  it('a flat series fits without dividing by zero', () => {
    const { lo, hi } = sparkRange([7, 7, 7], 'fit');
    expect(hi).toBeGreaterThan(lo);
  });
});

describe('sparkPoints', () => {
  it('keeps the existing zero-based drawing', () => {
    // height 32: 10 is the top (y = 1), 0 is the bottom (y = 31).
    expect(ys(sparkPoints([0, 10], 100, 32))).toEqual([31, 1]);
  });
  it('shows movement in a steady series that the zero scale flattens', () => {
    const steady = [9800, 10200, 9800, 10200];
    const zero = ys(sparkPoints(steady, 100, 32));
    const fit = ys(sparkPoints(steady, 100, 32, 'fit'));
    expect(Math.max(...zero) - Math.min(...zero)).toBeLessThan(2);
    expect(Math.max(...fit) - Math.min(...fit)).toBeGreaterThan(8);
  });
  it('keeps every point inside the box', () => {
    for (const scale of ['zero', 'fit'] as const) {
      for (const y of ys(sparkPoints([3, 9, 1, 12, 0], 100, 32, scale))) {
        expect(y).toBeGreaterThanOrEqual(0);
        expect(y).toBeLessThanOrEqual(32);
      }
    }
  });
});
