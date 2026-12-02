// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';

// axe "empty-table-header": a column header with no text is announced as nothing by a
// screen reader. An actions column gets a visually hidden label instead.
const sources = import.meta.glob('./{pages,components}/*.tsx', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

describe('table headers', () => {
  it('scans the page and component sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it('has no empty <th> in any page or component', () => {
    const empty = Object.entries(sources)
      .filter(([, src]) => /<th\s*\/>|<th(\s[^>]*)?>\s*<\/th>/.test(src))
      .map(([file]) => file);
    expect(empty).toEqual([]);
  });
});
