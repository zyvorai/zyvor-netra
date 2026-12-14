// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { listenQueueRows } from './listenQueues';

describe('listenQueueRows', () => {
  it('is empty for no response or the legacy invented shape', () => {
    expect(listenQueueRows(null)).toEqual([]);
    expect(listenQueueRows({ queues: [{ node: 'n1' }] } as any)).toEqual([]);
  });

  it('reads the real top[] entry fields', () => {
    const rows = listenQueueRows({ top: [{ node: 'n1', addr: '0.0.0.0', port: 8080, queue: 120, max: 128, synRecv: 4, peakPct: 94 }] });
    expect(rows).toEqual([{ node: 'n1', title: 'n1', detail: '0.0.0.0:8080 · queue 120/128 · synRecv 4 · peak 94%' }]);
  });

  it('caps the rows', () => {
    expect(listenQueueRows({ top: Array.from({ length: 30 }, () => ({ node: 'n', queue: 1 })) })).toHaveLength(12);
  });
});
