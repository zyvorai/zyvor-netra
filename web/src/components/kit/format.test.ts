// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { count } from './format';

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
