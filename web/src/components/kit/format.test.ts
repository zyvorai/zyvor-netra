// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { count, fixed } from './format';

describe('count', () => {
  it('groups the digits of a big counter so it can be read', () => {
    expect(count(1248034)).toBe((1248034).toLocaleString());
    expect(count(1248034)).not.toBe('1248034');
  });
  it('leaves small numbers and zero alone', () => {
    expect(count(0)).toBe('0');
    expect(count(7)).toBe('7');
  });
  it('rounds a fractional value to a whole count', () => {
    expect(count(41.6)).toBe('42');
  });
  it('treats a missing or non-numeric value as zero rather than printing NaN', () => {
    expect(count(undefined)).toBe('0');
    expect(count(null)).toBe('0');
    expect(count('12')).toBe('12');
    expect(count(Number.NaN)).toBe('0');
  });
});

import { bytes, compact } from './format';

describe('unit carry at the boundary', () => {
  it('compact rolls a value that rounds to 1000 into the next unit', () => {
    expect(compact(999_999)).toBe('1.0M');
    expect(compact(999_950_000)).toBe('1.0B');
    expect(compact(999_940)).toBe('999.9K');
  });
  it('bytes rolls a value that rounds to 1000 into the next unit', () => {
    expect(bytes(999.6)).toBe('1.0 KB');
    expect(bytes(999_999)).toBe('1.0 MB');
    expect(bytes(999)).toBe('999 B');
  });
});

describe('fixed', () => {
  it('formats a number to the given decimals', () => { expect(fixed(0.5, 2)).toBe('0.50'); });
  it('never throws on a missing or non-numeric value', () => {
    expect(fixed(undefined, 2)).toBe('—');
    expect(fixed(null, 2)).toBe('—');
    expect(fixed(NaN, 2)).toBe('—');
  });
});
