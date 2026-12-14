/**
 * The path endpoint always carries `edgeIntel` (a Go struct, never null), so "is it there" says
 * nothing: a node without the edge-intel object reports `{}`. It has data only when a bucket
 * saw samples or a counter is non-zero.
 */
export function hasEdgeIntel(edge: { handshake?: { count?: number; totalNs?: number; maxNs?: number }[]; rtt?: { count?: number; totalNs?: number; maxNs?: number }[]; counts?: Record<string, number> } | null | undefined): boolean {
  if (!edge) return false;
  const sampled = (b?: { count?: number }[]) => (b || []).some((x) => (x?.count || 0) > 0);
  return sampled(edge.handshake) || sampled(edge.rtt) || Object.values(edge.counts || {}).some((n) => (n || 0) > 0);
}
