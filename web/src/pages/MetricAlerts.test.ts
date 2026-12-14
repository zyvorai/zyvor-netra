import { describe, expect, it } from 'vitest';
import { since } from './MetricAlerts';

const now = Date.parse('2026-12-02T12:00:00Z');
describe('MetricAlerts since()', () => {
  it('does not show 60m or 24.0h for a value just under the next unit', () => {
    expect(since(new Date(now - 3599 * 1000).toISOString(), now)).toBe('59m');
    expect(since(new Date(now - 86399 * 1000).toISOString(), now)).toBe('23.9h');
  });
  it('shows a dash instead of NaN for a missing time', () => {
    expect(since('', now)).toBe('—');
    expect(since('garbage', now)).toBe('—');
  });
});
