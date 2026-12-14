// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { summarizeDrift } from './processDrift';

describe('summarizeDrift', () => {
  it('is empty for no response', () => {
    expect(summarizeDrift(null)).toEqual({ rows: [], coverageGap: false });
    expect(summarizeDrift({})).toEqual({ rows: [], coverageGap: false });
  });

  it('counts real anomalies and splits the coverage-gap anomaly out', () => {
    const s = summarizeDrift({
      anomalies: [
        { severity: 'warning', kind: 'capdrift-gained', subject: 'prod/web-1', message: 'process gained [CAP_NET_ADMIN]' },
        { severity: 'info', kind: 'capdrift-coverage-gap', subject: 'node-a', message: 'agent restarted recently' },
      ],
      events: [{ comm: 'nginx', pid: 7 }],
    });
    expect(s.rows).toHaveLength(1);
    expect(s.rows[0].kind).toBe('capdrift-gained');
    expect(s.coverageGap).toBe(true);
  });

  it('a coverage gap alone is not a finding', () => {
    const s = summarizeDrift({ anomalies: [{ kind: 'exehash-coverage-gap' }] });
    expect(s.rows).toEqual([]);
    expect(s.coverageGap).toBe(true);
  });
});
