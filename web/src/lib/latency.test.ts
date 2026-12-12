// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { experienceLatencyParts, formatLatencyUs } from './latency';

describe('formatLatencyUs', () => {
  it('picks the unit people read', () => {
    expect(formatLatencyUs(850)).toBe('850 µs');
    expect(formatLatencyUs(1500)).toBe('1.5 ms');
    expect(formatLatencyUs(12_400)).toBe('12 ms');
    expect(formatLatencyUs(999_000)).toBe('999 ms');
    expect(formatLatencyUs(1_200_000)).toBe('1.2 s');
    expect(formatLatencyUs(25_000_000)).toBe('25 s');
  });
  it('gives nothing for zero, missing or invalid values', () => {
    expect([formatLatencyUs(0), formatLatencyUs(undefined), formatLatencyUs(-5), formatLatencyUs(Number.NaN)]).toEqual(['', '', '', '']);
  });
});

describe('experienceLatencyParts', () => {
  it('shows connect and dns side by side with their maximums', () => {
    expect(experienceLatencyParts({ avgConnectUs: 12_000, maxConnectUs: 40_000, avgDnsUs: 45_000, maxDnsUs: 180_000 })).toEqual(['connect 12 ms (max 40 ms)', 'dns 45 ms (max 180 ms)']);
  });
  it('leaves out a stage with no samples instead of showing zero', () => {
    expect(experienceLatencyParts({ avgDnsUs: 45_000 })).toEqual(['dns 45 ms']);
    expect(experienceLatencyParts({})).toEqual([]);
  });
  it('does not repeat the maximum when it equals the average', () => {
    expect(experienceLatencyParts({ avgConnectUs: 5000, maxConnectUs: 5000 })).toEqual(['connect 5.0 ms']);
  });
});
