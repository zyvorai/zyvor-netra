// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export type DropFlow = { src?: string; srcPort?: number; dst?: string; dstPort?: number; reason?: string; location?: string };

function endpoint(addr?: string, port?: number): string {
  if (!addr) return '';
  return port ? `${addr}:${port}` : addr;
}

/** Row title for a drop-info flow. A drop with no readable address (e.g. NOT_SPECIFIED from kauditd) is named by its reason and dropping function instead of ": → :". */
export function dropFlowLabel(f: DropFlow): string {
  const src = endpoint(f.src, f.srcPort), dst = endpoint(f.dst, f.dstPort);
  if (src || dst) return `${src || 'unknown'} → ${dst || 'unknown'}`;
  const what = f.reason || '';
  if (what && f.location) return `${what} @ ${f.location}`;
  return what || f.location || 'drop';
}
