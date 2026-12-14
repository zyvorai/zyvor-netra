// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/ebpf/tcp-events (internal/api/tcp_events.go tcpEventsView): per-node
// sensor status, cumulative totals, state `transitions` and per-flow retransmit/RST `flows`.
// It never sends an `events` or `items` array.
export type TCPEventsView = {
  nodes?: { node: string; reporting?: boolean }[];
  nodesReporting?: number;
  nodesNotReporting?: number;
  totals?: { retransmits?: number; rstSent?: number; rstReceived?: number; stateTransitions?: number };
  transitions?: { from: string; to: string; count: number }[];
  flows?: { node?: string; src?: string; dst?: string; srcPort?: number; dstPort?: number; retransmits?: number; rstSent?: number; rstReceived?: number }[];
};

export type TCPEventRow = { title: string; detail: string };

/** Flattens flows (retransmit/RST per connection) then state transitions into display rows. */
export function tcpEventRows(v: TCPEventsView | null | undefined): TCPEventRow[] {
  const rows: TCPEventRow[] = [];
  for (const f of v?.flows || []) {
    const counts = [
      f.retransmits ? `retransmits ${f.retransmits}` : '',
      f.rstSent ? `RST sent ${f.rstSent}` : '',
      f.rstReceived ? `RST received ${f.rstReceived}` : '',
    ].filter(Boolean);
    rows.push({ title: `${f.src}:${f.srcPort} → ${f.dst}:${f.dstPort}`, detail: [f.node, ...counts].filter(Boolean).join(' · ') });
  }
  for (const t of v?.transitions || []) rows.push({ title: `${t.from} → ${t.to}`, detail: `state transition · n=${t.count}` });
  return rows;
}
