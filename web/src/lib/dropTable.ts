// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { dropFlowLabel, type DropFlow } from './dropFlow';

export type SortDir = 'asc' | 'desc';
export type SortState<K extends string> = { key: K; dir: SortDir };

export type ReasonCategory = 'policy' | 'network' | 'resource' | 'protocol' | 'other';

/** Buckets a kernel skb drop reason (SKB_DROP_REASON_*) into a coarse category that picks the chip colour. */
export function reasonCategory(reason?: string): ReasonCategory {
  const r = (reason || '').toUpperCase();
  if (/POLICY|NETFILTER|FILTER|XFRM|SECURITY|CT_|CONNTRACK/.test(r)) return 'policy';
  if (/NOMEM|FULL|QUEUE|BACKLOG|OVERFLOW|LIMIT|CPU|NO_BUF|SOCKET_RCVBUFF/.test(r)) return 'resource';
  if (/TCP|UDP|ICMP|CSUM|CHECKSUM|PROTO|SEQ|INVALID|FRAG|HDR|SHORT|PKT_TOO/.test(r)) return 'protocol';
  if (/NEIGH|ROUTE|NO_ROUTE|DEV|IP_|MAC|VLAN|OTHERHOST|UNHANDLED|NOT_SPECIFIED/.test(r)) return 'network';
  return 'other';
}

/** "SKB_DROP_REASON_TCP_CSUM" to "TCP_CSUM": the prefix carries no information on a page about drops. */
export function shortReason(reason?: string): string {
  return (reason || 'drop').replace(/^SKB_DROP_REASON_/, '');
}

export type DropRow = { reason: string; location: string; endpoints: string; hasAddr: boolean; count: number; node: string };
export type DropSortKey = 'reason' | 'location' | 'endpoints' | 'count' | 'node';

export type DropInfoFlowIn = DropFlow & { count?: number; node?: string };

export function dropRows(flows: DropInfoFlowIn[] | null | undefined): DropRow[] {
  return (flows || []).map((f) => {
    const label = dropFlowLabel(f);
    const hasAddr = !!(f.src || f.dst);
    return { reason: f.reason || 'drop', location: f.location || '', endpoints: hasAddr ? label : '', hasAddr, count: Number(f.count) || 0, node: f.node || '' };
  });
}

const cmp = (a: string | number, b: string | number) => (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), undefined, { numeric: true }));

/** Stable sort of a copy. Ties fall back to count descending so the order is deterministic. */
export function sortRows<T extends Record<string, any>, K extends string>(rows: T[], s: SortState<K>): T[] {
  const sign = s.dir === 'asc' ? 1 : -1;
  return rows
    .map((r, i) => ({ r, i }))
    .sort((x, y) => sign * cmp(x.r[s.key], y.r[s.key]) || (Number(y.r.count) || 0) - (Number(x.r.count) || 0) || x.i - y.i)
    .map((x) => x.r);
}

/** Clicking the active column flips direction; a new column starts at its natural direction (text ascending, numbers descending). */
export function nextSort<K extends string>(cur: SortState<K>, key: K, numeric: K[] = ['count' as K]): SortState<K> {
  if (cur.key === key) return { key, dir: cur.dir === 'asc' ? 'desc' : 'asc' };
  return { key, dir: numeric.includes(key) ? 'desc' : 'asc' };
}

export const ariaSort = (cur: SortState<string>, key: string): 'ascending' | 'descending' | 'none' =>
  cur.key !== key ? 'none' : cur.dir === 'asc' ? 'ascending' : 'descending';

/** Bar width as a whole percent of the largest value; a non-zero value never rounds below 2 so it stays visible. */
export function barPercent(value: number, max: number): number {
  if (!(max > 0) || !(value > 0)) return 0;
  return Math.min(100, Math.max(2, Math.round((value / max) * 100)));
}

/** First `limit` rows unless expanded; reports how many are hidden. */
export function visibleSlice<T>(rows: T[], expanded: boolean, limit: number): { shown: T[]; hidden: number } {
  if (expanded || rows.length <= limit) return { shown: rows, hidden: 0 };
  return { shown: rows.slice(0, limit), hidden: rows.length - limit };
}

export type TcpFlowRow = { flow: string; retransmits: number; rstSent: number; rstReceived: number; node: string };
export type TcpSortKey = 'flow' | 'retransmits' | 'rstSent' | 'rstReceived' | 'node';
export const TCP_NUMERIC: TcpSortKey[] = ['retransmits', 'rstSent', 'rstReceived'];
export const DROP_NUMERIC: DropSortKey[] = ['count'];

export function tcpFlowRows(flows: { node?: string; src?: string; dst?: string; srcPort?: number; dstPort?: number; retransmits?: number; rstSent?: number; rstReceived?: number }[] | null | undefined): TcpFlowRow[] {
  return (flows || []).map((f) => {
    const a = f.src ? (f.srcPort ? `${f.src}:${f.srcPort}` : f.src) : 'unknown';
    const b = f.dst ? (f.dstPort ? `${f.dst}:${f.dstPort}` : f.dst) : 'unknown';
    return { flow: `${a} → ${b}`, retransmits: f.retransmits || 0, rstSent: f.rstSent || 0, rstReceived: f.rstReceived || 0, node: f.node || '' };
  });
}
