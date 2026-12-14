// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { l7SampleRows, l7SampleTotal } from './l7Sample';

describe('l7SampleRows', () => {
  it('is empty for no response or the legacy invented shape', () => {
    expect(l7SampleRows(null)).toEqual([]);
    expect(l7SampleRows({ items: [{ method: 'GET' }] } as any)).toEqual([]);
    expect(l7SampleTotal(null)).toBe(0);
  });

  it('turns real protocol and host aggregates into rows', () => {
    const v = {
      protocols: [{ protocol: 'http', role: 'served', requests: 40, errors: 2, ops: [{ op: 'GET', count: 30 }, { op: 'POST', count: 10 }] }],
      hosts: [{ role: 'issued', host: 'api.example.com', op: 'GET', count: 7 }],
    };
    expect(l7SampleRows(v)).toEqual([
      { title: 'http served', detail: '40 requests · 2 errors · GET 30, POST 10' },
      { title: 'api.example.com', detail: 'issued · GET · n=7' },
    ]);
    expect(l7SampleTotal(v)).toBe(40);
  });
});
