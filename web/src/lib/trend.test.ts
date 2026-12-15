import { describe, expect, it } from 'vitest';
import { liveStatusText, trendOf } from './trend';

describe('trendOf', () => {
  it('needs enough samples', () => {
    expect(trendOf(undefined)).toBeUndefined();
    expect(trendOf([1, 2, 3])).toBeUndefined();
    expect(trendOf([1, NaN, 2, 3, 4, Infinity])).toBeUndefined();
  });
  it('detects a rise and a fall', () => {
    const up = trendOf([10, 10, 10, 20, 20, 20])!;
    expect(up.dir).toBe('up');
    expect(up.label).toBe('up 100%');
    const down = trendOf([20, 20, 20, 10, 10, 10])!;
    expect(down.dir).toBe('down');
    expect(down.label).toBe('down 50%');
  });
  it('treats small changes as flat', () => {
    expect(trendOf([100, 100, 101, 101, 102, 102])!.dir).toBe('flat');
  });
  it('handles all zeros and a jump from zero', () => {
    expect(trendOf([0, 0, 0, 0, 0, 0])!.label).toBe('steady');
    const j = trendOf([0, 0, 0, 5, 5, 5])!;
    expect(j.dir).toBe('up');
    expect(j.pct).toBe(999);
  });
});

describe('liveStatusText', () => {
  it('is stable per state', () => {
    expect(liveStatusText('live', 5)).toBe('Live, refreshing every 5 seconds');
    expect(liveStatusText('stale', 5)).toMatch(/delayed/);
    expect(liveStatusText('idle', 5)).toBe('Loading');
  });
});
