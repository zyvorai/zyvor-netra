// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/l7/sampled and /api/v1/l7/tls (internal/api/l7_sample.go l7SampleView):
// aggregates, not an event list: `protocols[]` (per protocol and role: requests, errors, top
// ops) and `hosts[]` (role, host, op, count). There is no `items`, `ops` or `samples` array.
export type L7SampleView = {
  protocols?: { protocol: string; role?: string; requests?: number; errors?: number; ops?: { op: string; count: number }[] }[];
  hosts?: { role?: string; host: string; op?: string; count?: number }[];
};

export type L7SampleRow = { title: string; detail: string };

/** Protocol aggregates first, then the busiest host/op pairs. */
export function l7SampleRows(v: L7SampleView | null | undefined): L7SampleRow[] {
  const rows: L7SampleRow[] = [];
  for (const p of v?.protocols || []) {
    const ops = (p.ops || []).slice(0, 3).map((o) => `${o.op} ${o.count}`).join(', ');
    rows.push({
      title: [p.protocol, p.role].filter(Boolean).join(' '),
      detail: [`${p.requests ?? 0} requests`, p.errors ? `${p.errors} errors` : '', ops].filter(Boolean).join(' · '),
    });
  }
  for (const h of v?.hosts || []) rows.push({ title: h.host, detail: [h.role, h.op, h.count != null ? `n=${h.count}` : ''].filter(Boolean).join(' · ') });
  return rows;
}

/** Total sampled requests across protocols (0 when the sensor reports nothing). */
export function l7SampleTotal(v: L7SampleView | null | undefined): number {
  return (v?.protocols || []).reduce((n, p) => n + (p.requests || 0), 0);
}
