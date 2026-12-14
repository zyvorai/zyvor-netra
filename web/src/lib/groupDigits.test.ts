import { describe, it, expect } from 'vitest';
import { groupDigits } from './groupDigits';
import { count } from '../components/kit/format';

describe('groupDigits', () => {
  it('groups standalone integers of 4+ digits like count()', () => {
    expect(groupDigits('432950 TCP connect attempts but only 12 completed')).toBe(`${count(432950)} TCP connect attempts but only 12 completed`);
    expect(groupDigits('1234 and 1234567.')).toBe(`${count(1234)} and ${count(1234567)}.`);
    expect(groupDigits('(98765)')).toBe(`(${count(98765)})`);
    expect(groupDigits('432950 of 1000000')).toBe(`${count(432950)} of ${count(1000000)}`);
  });
  it('leaves numbers of 3 or fewer digits alone', () => {
    expect(groupDigits('999 of 100')).toBe('999 of 100');
  });
  it('leaves decimals alone', () => {
    expect(groupDigits('rate 12345.6 and 1.5 and 0.12345')).toBe('rate 12345.6 and 1.5 and 0.12345');
  });
  it('leaves IPs, versions, ids, hex, times, dates and ports alone', () => {
    for (const t of ['10.0.0.12', 'v1.2.34567', 'abc12345', 'id12345x', '0x1f2e3d4c', '12:30:45', '10.0.0.1:8080', '2024-01-05', 'pod-12345', 'a/12345', '12345-abc', 'k8s_1234']) {
      expect(groupDigits(`see ${t} now`)).toBe(`see ${t} now`);
    }
  });
  it('is safe for non-strings', () => {
    expect(groupDigits(undefined)).toBe('');
    expect(groupDigits(null)).toBe('');
  });
});
