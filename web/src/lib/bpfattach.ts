// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shapes of GET /api/v1/ebpf/attachments (internal/api/bpf_attach.go).
export type BpfProgram = { id?: number; name?: string; owner?: string; mode?: string };
export type BpfInterface = {
  name: string;
  type?: string;
  state?: string;
  xdp?: BpfProgram;
  tcxIngress?: BpfProgram[];
  tcxEgress?: BpfProgram[];
  tcIngress?: BpfProgram[];
  tcEgress?: BpfProgram[];
};
export type BpfNode = {
  node: string;
  reporting?: boolean;
  unavailable?: string;
  error?: string;
  total?: number;
  truncated?: number;
  attached?: BpfInterface[];
};
export type BpfFinding = { severity?: string; kind?: string; node?: string; message?: string; value?: number };
export type BpfAttachResponse = { nodes?: BpfNode[]; findings?: BpfFinding[] };

export type BpfRow = { node: string; iface: string; point: string; name: string; owner: string; mode?: string };

export type BpfSummary = {
  nodes: BpfNode[];
  rows: BpfRow[];
  findings: BpfFinding[];
  netra: number;
  cilium: number;
  foreign: number;
  missing: number;
};

const POINTS: [keyof BpfInterface, string][] = [
  ['tcxIngress', 'tcx ingress'],
  ['tcxEgress', 'tcx egress'],
  ['tcIngress', 'tc ingress'],
  ['tcEgress', 'tc egress'],
];

// summarize flattens the per-interface inventory into table rows and counts.
// "missing" is the number of Netra hooks the drift findings say are gone (the
// finding's value is that count); "foreign" is programs owned by neither Netra
// nor Cilium.
export function summarize(resp: BpfAttachResponse | null | undefined): BpfSummary {
  const nodes = resp?.nodes ?? [];
  const findings = resp?.findings ?? [];
  const rows: BpfRow[] = [];
  for (const n of nodes) {
    for (const ia of n.attached ?? []) {
      if (ia.xdp) {
        rows.push({ node: n.node, iface: ia.name, point: 'xdp', name: ia.xdp.name || `program ${ia.xdp.id ?? '?'}`, owner: ia.xdp.owner || 'other', mode: ia.xdp.mode });
      }
      for (const [key, point] of POINTS) {
        for (const p of (ia[key] as BpfProgram[] | undefined) ?? []) {
          rows.push({ node: n.node, iface: ia.name, point, name: p.name || `program ${p.id ?? '?'}`, owner: p.owner || 'other' });
        }
      }
    }
  }
  return {
    nodes,
    rows,
    findings,
    netra: rows.filter((r) => r.owner === 'netra').length,
    cilium: rows.filter((r) => r.owner === 'cilium').length,
    foreign: rows.filter((r) => r.owner !== 'netra' && r.owner !== 'cilium').length,
    missing: findings.filter((f) => f.kind === 'bpf-netra-hook-missing').reduce((a, f) => a + (f.value || 1), 0),
  };
}
