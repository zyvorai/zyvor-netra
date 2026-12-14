// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { tcpEventRows } from './tcpEvents';

describe('tcpEventRows', () => {
  it('is empty for no response or the legacy invented shape', () => {
    expect(tcpEventRows(null)).toEqual([]);
    expect(tcpEventRows({ events: [{ type: 'rst' }] } as any)).toEqual([]);
  });

  it('turns real flows and transitions into rows', () => {
    const rows = tcpEventRows({
      flows: [{ node: 'n1', src: '10.0.0.1', srcPort: 4000, dst: '10.0.0.2', dstPort: 443, retransmits: 3, rstReceived: 1 }],
      transitions: [{ from: 'ESTABLISHED', to: 'CLOSE_WAIT', count: 9 }],
    });
    expect(rows).toEqual([
      { title: '10.0.0.1:4000 → 10.0.0.2:443', detail: 'n1 · retransmits 3 · RST received 1' },
      { title: 'ESTABLISHED → CLOSE_WAIT', detail: 'state transition · n=9' },
    ]);
  });
});
