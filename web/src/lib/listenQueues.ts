// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/listen-queues (internal/api/listen_queues.go listenQueuesView): the busiest
// listeners are `top[]`, each a models.ListenQueueEntry plus `node`: addr, port, queue (current
// depth), max (backlog limit), synRecv (omitted when 0), peakPct. There is no `listen`, `backlog`
// or `address` field, and no `queues`/`items` array.
export type ListenQueuesResp = {
  top?: { node?: string; addr?: string; port?: number; queue?: number; max?: number; synRecv?: number; peakPct?: number }[];
};

export type ListenQueueRow = { node: string; title: string; detail: string };

export function listenQueueRows(d: ListenQueuesResp | null | undefined, limit = 12): ListenQueueRow[] {
  return (d?.top || []).slice(0, limit).map((e) => {
    const addr = e.addr ? `${e.addr}${e.port != null ? `:${e.port}` : ''}` : '';
    return {
      node: e.node || '',
      title: e.node || addr,
      detail: [
        addr,
        e.queue != null ? `queue ${e.queue}${e.max ? `/${e.max}` : ''}` : '',
        e.synRecv ? `synRecv ${e.synRecv}` : '',
        e.peakPct != null ? `peak ${e.peakPct}%` : '',
      ].filter(Boolean).join(' · '),
    };
  });
}
