// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/insights/rates (models.RateWindow): `metrics[]` holds ONE row per source
// (workload) with several per-second figures side by side. There is no per-row `metric`, `name`,
// `rate` or `value` field.
export type RateMetric = {
  source?: string;
  packetsPerSecond?: number;
  bytesPerSecond?: number;
  blockedPerSecond?: number;
  connectionsPerSecond?: number;
  dnsQueriesPerSecond?: number;
  dnsFailuresPerSecond?: number;
};

export type RateRow = { source: string; detail: string };

const FIELDS: [keyof RateMetric, string][] = [
  ['packetsPerSecond', 'pkts'],
  ['bytesPerSecond', 'B'],
  ['blockedPerSecond', 'blocked'],
  ['connectionsPerSecond', 'conns'],
  ['dnsQueriesPerSecond', 'dns'],
  ['dnsFailuresPerSecond', 'dns fail'],
];

/** One display row per source, listing its non-zero rates (e.g. "12.50 pkts/s · 3.00 blocked/s"). */
export function rateRows(metrics: RateMetric[] | null | undefined, limit = 12): RateRow[] {
  return (metrics || []).slice(0, limit).map((m) => ({
    source: m.source || '—',
    detail: FIELDS.filter(([k]) => Number(m[k] || 0) > 0).map(([k, label]) => `${Number(m[k]).toFixed(2)} ${label}/s`).join(' · ') || 'idle',
  }));
}
