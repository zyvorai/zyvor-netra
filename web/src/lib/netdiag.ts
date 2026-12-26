// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Shape of GET /api/v1/netdiag (internal/netdiag.Report) and the small pure helpers the page uses.

export type NetDiagFinding = {
  id: string;
  severity: 'critical' | 'warning';
  area: string;
  subject?: string;
  title: string;
  evidence: string[];
  hint: string;
  tradeoff?: string;
  commands: { check?: string; fix?: string; verify?: string; undo?: string };
};
export type NetDiagNode = { node: string; warming: boolean; windowSeconds: number; findings: NetDiagFinding[]; unknown: string[] };
export type NetDiagReport = { nodes: NetDiagNode[]; cluster: NetDiagFinding[]; clusterUnknown: string[]; limitations: string[] };

export function allFindings(r: NetDiagReport): NetDiagFinding[] {
  return [...r.cluster, ...r.nodes.flatMap((n) => n.findings)];
}

// headline never calls a node healthy while its counters are still warming or a
// source could not be read.
export function headline(r: NetDiagReport): string {
  const count = allFindings(r).length;
  if (count) return `${count} finding${count === 1 ? '' : 's'}.`;
  if (!r.nodes.length) return 'No node is reporting network diagnostics.';
  if (r.nodes.some((n) => n.warming)) return 'Warming up: counter findings need two reports.';
  if (r.clusterUnknown.length || r.nodes.some((n) => n.unknown.length)) return 'No finding in what could be read.';
  return 'No network problem found by these checks.';
}
