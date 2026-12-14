// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Threat-board endpoints and the response key that holds each board's rows. A key may be a dotted
// path ('result.hits'): some handlers wrap their result (encrypted-dns, ai-destinations).
export type Board = {
  id: string;
  label: string;
  group: string;
  path: string;
  note?: string;
  empty?: string;
  listKeys: string[];
};

export const BOARDS: Board[] = [
  { id: 'tls', label: 'TLS fingerprints', group: 'Encrypted', path: '/api/v1/ebpf/tls-fingerprints?limit=100', listKeys: ['fingerprints'], empty: 'No TLS fingerprints observed yet.' },
  { id: 'tls-risk', label: 'JA3 risk', group: 'Encrypted', path: '/api/v1/ebpf/tls-fingerprints/risk?limit=100', listKeys: ['items'], empty: 'No rare JA3 / ECH risk rows.' },
  { id: 'encdns', label: 'Encrypted DNS', group: 'Encrypted', path: '/api/v1/ebpf/encrypted-dns?limit=100', listKeys: ['result.hits', 'hits'], empty: 'No DoT/DoH hits.' },
  { id: 'ech', label: 'ECH / missing SNI', group: 'Encrypted', path: '/api/v1/insights/ech-blind?limit=100', listKeys: ['findings', 'items'], empty: 'No ECH-blind findings.' },
  { id: 'shadow', label: 'Shadow SaaS', group: 'Fit', path: '/api/v1/insights/shadow-saas?limit=100', listKeys: ['findings', 'items'], empty: 'No shadow SaaS findings.' },
  { id: 'experience', label: 'Experience', group: 'Fit', path: '/api/v1/insights/experience?limit=100', listKeys: ['workloads', 'rows', 'items'], empty: 'No experience scores yet.' },
  { id: 'destrisk', label: 'Destination risk', group: 'Fit', path: '/api/v1/insights/destination-risk?limit=100', listKeys: ['destinations', 'items'], empty: 'No destination-risk rows.' },
  { id: 'zt', label: 'Zero Trust drafts', group: 'Fit', path: '/api/v1/insights/zero-trust?limit=50', listKeys: ['drafts', 'items'], empty: 'No zero-trust drafts.' },
  { id: 'microseg', label: 'Microseg', group: 'Fit', path: '/api/v1/insights/microseg?limit=50', listKeys: ['leaseDrafts', 'suggestions', 'drafts', 'items'], empty: 'No microseg lease drafts.' },
  { id: 'packs', label: 'Policy packs', group: 'Fit', path: '/api/v1/insights/policy-packs?limit=50', listKeys: ['packs', 'items'], empty: 'No policy packs.' },
  { id: 'identity', label: 'Identity drafts', group: 'Fit', path: '/api/v1/insights/identity-drafts?limit=50', listKeys: ['drafts', 'items'], empty: 'No identity drafts.' },
  { id: 'exfil', label: 'Exfil heuristics', group: 'Threat', path: '/api/v1/insights/exfil?limit=100', listKeys: ['findings', 'items'], empty: 'No exfil heuristics.' },
  { id: 'lateral', label: 'Lateral playbooks', group: 'Threat', path: '/api/v1/insights/lateral?limit=50', listKeys: ['playbooks', 'items'], empty: 'No lateral playbooks.' },
  { id: 'catdeny', label: 'Category deny', group: 'Threat', path: '/api/v1/insights/category-deny?limit=50', listKeys: ['drafts', 'items'], empty: 'No category-deny drafts.' },
  { id: 'dnsintel', label: 'DNS intel hits', group: 'Threat', path: '/api/v1/intel/dns-hits?limit=100', listKeys: ['hits', 'items'], empty: 'No DNS intel hits.' },
  { id: 'intel', label: 'Threat intel feed', group: 'Threat', path: '/api/v1/intel/feed', listKeys: ['entries', 'items'], empty: 'Threat feed empty.' },
  { id: 'appcat', label: 'App categories', group: 'Ops', path: '/api/v1/ebpf/app-categories?limit=100', listKeys: ['hits', 'items'], empty: 'No app-category hits.' },
  { id: 'compliance', label: 'Compliance', group: 'Ops', path: '/api/v1/compliance?limit=100', listKeys: ['packs', 'checks', 'items', 'findings'], empty: 'No compliance packs.' },
  { id: 'ainet', label: 'AI destinations', group: 'Ops', path: '/api/v1/ebpf/ai-destinations?limit=100', listKeys: ['result.hits', 'hits', 'items', 'destinations'], empty: 'No GenAI destinations matched.' },
  { id: 'automitigate', label: 'Auto-mitigate', group: 'Ops', path: '/api/v1/ebpf/auto-mitigate', listKeys: ['recent', 'actions', 'items'], empty: 'No recent auto-mitigate actions.' },
  { id: 'automitigate-preview', label: 'Auto-mitigate preview', group: 'Ops', path: '/api/v1/ebpf/auto-mitigate/preview', listKeys: ['candidates', 'preview', 'items', 'actions'], empty: 'No shadow auto-mitigate candidates.' },
  { id: 'reasons', label: 'Drop reasons', group: 'Ops', path: '/api/v1/ebpf/reasons', listKeys: ['items', 'reasons', 'buckets'], empty: 'No reason buckets.' },
  { id: 'prevention', label: 'Prevention report', group: 'Ops', path: '/api/v1/report/prevention', listKeys: ['gaps', 'coverage', 'sections', 'items'], empty: 'Prevention report has no list rows — see headline/coverageScore above.' },
  { id: 'clusters', label: 'Fleet clusters', group: 'Fleet', path: '/api/v1/fleet/clusters', listKeys: ['clusters', 'items'], empty: 'No fleet clusters configured.' },
  { id: 'tenants', label: 'Fleet tenants', group: 'Fleet', path: '/api/v1/fleet/tenants', listKeys: ['tenants', 'items'], empty: 'No fleet tenants.' },
];

export function dig(obj: any, path: string): any {
  return path.split('.').reduce((acc, key) => (acc == null ? undefined : acc[key]), obj);
}

export function pickList(data: any, keys: string[]): any[] {
  if (!data) return [];
  for (const k of keys) {
    const v = dig(data, k);
    if (Array.isArray(v)) return v;
  }
  if (Array.isArray(data)) return data;
  return [];
}

