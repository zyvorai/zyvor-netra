// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { parseRecents, pushRecent } from './recents';

describe('recents', () => {
  it('moves a repeat to the front and caps the list', () => {
    expect(pushRecent(['a', 'b', 'c'], 'b')).toEqual(['b', 'a', 'c']);
    expect(pushRecent(['a', 'b', 'c'], 'd', 3)).toEqual(['d', 'a', 'b']);
  });
  it('parses defensively', () => {
    expect(parseRecents(null)).toEqual([]);
    expect(parseRecents('{bad')).toEqual([]);
    expect(parseRecents('{"a":1}')).toEqual([]);
    expect(parseRecents('["a",3,"a","b"]')).toEqual(['a', 'b']);
    expect(parseRecents('["a","b"]', new Set(['b']))).toEqual(['b']);
  });
});
