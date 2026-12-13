// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { parseUID } from './parseUID';

describe('parseUID', () => {
  it('accepts a whole number, including an explicit 0', () => {
    expect(parseUID('1000')).toBe(1000);
    expect(parseUID(' 33 ')).toBe(33);
    expect(parseUID('0')).toBe(0);
    expect(parseUID('4294967295')).toBe(4294967295);
  });
  it('does not turn an empty or unreadable box into root', () => {
    for (const s of ['', '   ', 'abc', '10x', '-1', '1.5', '1e3', '0x10', '4294967296', '99999999999']) {
      expect(parseUID(s), JSON.stringify(s)).toBeNull();
    }
  });
});
