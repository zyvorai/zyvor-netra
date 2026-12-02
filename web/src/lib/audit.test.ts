import { describe, it, expect } from 'vitest';
import { auditActionClass, filterAudit } from './audit';

describe('auditActionClass', () => {
  it('classifies delete and deny actions as destructive', () => {
    expect(auditActionClass('policy.delete')).toBe('action-destructive');
    expect(auditActionClass('ebpf.deny.add')).toBe('action-destructive');
    expect(auditActionClass('ebpf.deny.delete')).toBe('action-destructive');
  });

  it('classifies add/apply/mode actions as mutating', () => {
    expect(auditActionClass('ebpf.allow.add')).toBe('action-mutating');
    expect(auditActionClass('policy.apply')).toBe('action-mutating');
    expect(auditActionClass('ebpf.mode')).toBe('action-mutating');
  });

  it('classifies start/stop/rollback actions as lifecycle', () => {
    expect(auditActionClass('capture.start')).toBe('action-lifecycle');
    expect(auditActionClass('capture.stop')).toBe('action-lifecycle');
    expect(auditActionClass('policy.rollback')).toBe('action-lifecycle');
  });

  it('returns empty string for unrecognized or missing actions', () => {
    expect(auditActionClass('insights.baseline.capture')).toBe('');
    expect(auditActionClass(undefined)).toBe('');
    expect(auditActionClass('')).toBe('');
  });
});

describe('filterAudit', () => {
  const rows = [
    { actor: 'admin', action: 'ebpf.deny.add', target: '203.0.113.5/32' },
    { actor: 'ci', action: 'policy.apply', target: 'prod/web' },
    { actor: 'admin', action: 'capture.start', target: 'node-a' },
  ];
  it('returns everything for an empty query', () => {
    expect(filterAudit(rows, '  ')).toHaveLength(3);
  });
  it('needs every word to match somewhere in actor, action or target', () => {
    expect(filterAudit(rows, 'admin deny')).toEqual([rows[0]]);
    expect(filterAudit(rows, 'PROD')).toEqual([rows[1]]);
    expect(filterAudit(rows, 'admin nothing')).toEqual([]);
  });
});
