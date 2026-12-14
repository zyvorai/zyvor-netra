// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { summarize } from './bpfattach';

describe('summarize', () => {
  it('is empty for no response', () => {
    const s = summarize(null);
    expect(s.rows).toEqual([]);
    expect(s.netra + s.cilium + s.foreign + s.missing).toBe(0);
  });

  it('flattens the real per-interface shape and counts owners', () => {
    const s = summarize({
      nodes: [
        {
          node: 'n1',
          attached: [
            { name: 'lo', tcxIngress: [{ id: 1, name: 'netra_ingress', owner: 'netra' }], tcxEgress: [{ id: 2, name: 'netra_egress', owner: 'netra' }] },
            { name: 'eth0', xdp: { id: 3, name: 'netra_xdp_ingress', owner: 'netra', mode: 'native' }, tcIngress: [{ id: 4, name: 'legacy', owner: 'other' }] },
            { name: 'lxc1', tcxIngress: [{ id: 5, name: 'cil_from_container', owner: 'cilium' }] },
          ],
        },
      ],
      findings: [{ kind: 'bpf-netra-hook-missing', severity: 'warning', node: 'n1', value: 2 }, { kind: 'bpf-no-interface-coverage', severity: 'info' }],
    });
    expect(s.rows.map((r) => `${r.iface}:${r.point}`)).toEqual(['lo:tcx ingress', 'lo:tcx egress', 'eth0:xdp', 'eth0:tc ingress', 'lxc1:tcx ingress']);
    expect(s.rows[2].mode).toBe('native');
    expect([s.netra, s.cilium, s.foreign]).toEqual([3, 1, 1]);
    expect(s.missing).toBe(2);
    expect(s.findings).toHaveLength(2);
  });

  it('names a program that has no name', () => {
    const s = summarize({ nodes: [{ node: 'n', attached: [{ name: 'x', tcxIngress: [{ id: 9, owner: 'other' }] }] }] });
    expect(s.rows[0].name).toBe('program 9');
  });
});
