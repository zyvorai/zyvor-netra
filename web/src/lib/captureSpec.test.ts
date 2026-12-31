import { describe, expect, it } from 'vitest';
import { captureLimits, captureScope } from './captureSpec';

describe('captureLimits', () => {
  it('reads port and duration', () => {
    expect(captureLimits('443', '2m')).toEqual({ port: 443, durationSeconds: 120 });
    expect(captureLimits('', '')).toEqual({});
  });
  it('refuses values it would otherwise drop', () => {
    for (const p of ['44e', '0', '70000', '-1', '1.5']) expect(() => captureLimits(p, '60s')).toThrow('Port');
    for (const d of ['90', '1d', '0s']) expect(() => captureLimits('', d)).toThrow('Duration');
  });
});

describe('captureScope', () => {
  it('names the interfaces a capture listens on', () => {
    expect(captureScope([{ node: 'n1', interfaces: ['ens3'] }])).toContain('n1 (ens3)');
    expect(captureScope([{ node: 'n1' }])).toBe('');
  });
});
