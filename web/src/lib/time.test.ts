// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { absoluteTime, relativeTime, toDate } from './time';

const now = Date.parse('2026-12-02T12:00:00Z');

describe('relativeTime', () => {
  it('uses the largest sensible unit', () => {
    expect(relativeTime('2026-12-02T11:59:58Z', now)).toBe('just now');
    expect(relativeTime('2026-12-02T11:59:18Z', now)).toBe('42s ago');
    expect(relativeTime('2026-12-02T11:55:00Z', now)).toBe('5m ago');
    expect(relativeTime('2026-12-02T09:00:00Z', now)).toBe('3h ago');
    expect(relativeTime('2026-11-30T12:00:00Z', now)).toBe('2d ago');
  });
  it('marks the future', () => {
    expect(relativeTime('2026-12-02T12:05:00Z', now)).toBe('in 5m');
  });
  it('shows a date for old values and a dash for unusable ones', () => {
    expect(relativeTime('2026-01-02T12:00:00Z', now)).toMatch(/2026/);
    expect(relativeTime('', now)).toBe('—');
    expect(relativeTime('not a time', now)).toBe('—');
    expect(relativeTime(undefined, now)).toBe('—');
  });
  it('accepts epoch milliseconds', () => {
    expect(relativeTime(now - 120000, now)).toBe('2m ago');
  });
});

describe('absoluteTime', () => {
  it('includes the ISO instant so it can be compared with logs', () => {
    expect(absoluteTime('2026-12-02T11:55:00Z')).toContain('2026-12-02T11:55:00.000Z');
    expect(absoluteTime('x')).toBe('');
  });
  it('toDate rejects empties', () => {
    expect(toDate(null)).toBeUndefined();
    expect(toDate(0)?.getTime()).toBe(0);
  });
});

describe('relativeTime unit boundaries', () => {
  it('never rounds up into a unit that is not reached yet', () => {
    expect(relativeTime(now - 3599 * 1000, now)).toBe('59m ago');
    expect(relativeTime(now - 86399 * 1000, now)).toBe('23h ago');
    expect(relativeTime(now - 59 * 1000, now)).toBe('59s ago');
  });
});

import { shortDuration } from './time';
describe('shortDuration', () => {
  it('rounds down at every unit boundary', () => {
    expect(shortDuration(59.9)).toBe('59s');
    expect(shortDuration(3599)).toBe('59m');
    expect(shortDuration(5400)).toBe('1.5h');
    expect(shortDuration(NaN)).toBe('—');
  });
});
