import { describe, expect, it } from 'vitest';
import { liveDenyPrompt, selectorFrom, shieldListBody } from './fwGuard';

describe('selectorFrom', () => {
  it('builds a selector from trimmed boxes', () => {
    expect(selectorFrom(' payments ', '', 'app = web')).toEqual({ namespace: 'payments', labels: { app: 'web' } });
  });
  it('refuses a malformed label instead of widening the selector', () => {
    expect(() => selectorFrom('payments', '', 'app:web')).toThrow('key=value');
    expect(() => selectorFrom('payments', '', '=web')).toThrow('key=value');
  });
});

describe('shieldListBody', () => {
  it('keeps the saved mode and thresholds and changes only the list', () => {
    const saved = { mode: 'audit', synPps: 100, protectedIpv4: ['10.0.0.1'], burstSeconds: 2 };
    expect(shieldListBody(saved, { protectedIpv4: ['10.0.0.1', '10.0.0.2'] })).toMatchObject({
      mode: 'audit', synPps: 100, udpPps: 0, burstSeconds: 2, protectedIpv4: ['10.0.0.1', '10.0.0.2'], protectedIpv6: [],
    });
  });
});

describe('liveDenyPrompt', () => {
  it('asks only for a deny added while enforcing', () => {
    const body = { cidr: '0.0.0.0/0', direction: 'egress' };
    expect(liveDenyPrompt(true, 'POST', '/api/v1/ebpf/cidr', body)).toContain('cidr=0.0.0.0/0');
    expect(liveDenyPrompt(false, 'POST', '/api/v1/ebpf/cidr', body)).toBeNull();
    expect(liveDenyPrompt(true, 'DELETE', '/api/v1/ebpf/cidr', body)).toBeNull();
    expect(liveDenyPrompt(true, 'POST', '/api/v1/ebpf/allow-cidr', body)).toBeNull();
    expect(liveDenyPrompt(true, 'POST', '/api/v1/ebpf/dns/delete', { name: 'a' })).toBeNull();
  });
});
