// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { rateRows } from './rates';

describe('rateRows', () => {
  it('is empty for no response', () => {
    expect(rateRows(null)).toEqual([]);
    expect(rateRows([])).toEqual([]);
  });

  it('lists the non-zero per-second figures of each source', () => {
    expect(rateRows([{ source: 'prod/web', packetsPerSecond: 12.5, bytesPerSecond: 0, blockedPerSecond: 3 }, { source: 'prod/idle' }])).toEqual([
      { source: 'prod/web', detail: '12.50 pkts/s · 3.00 blocked/s' },
      { source: 'prod/idle', detail: 'idle' },
    ]);
  });

  it('caps the rows', () => {
    expect(rateRows(Array.from({ length: 30 }, (_, i) => ({ source: `s${i}` })))).toHaveLength(12);
  });
});
