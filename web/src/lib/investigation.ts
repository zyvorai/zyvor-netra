// Read-only views over AgentReport. Never infer a winning policy from current config.
export type Scope = { namespace: string; pod: string; node: string; query: string; direction: string; protocol: string; action: string; host: string; port: string };
export const emptyScope: Scope = { namespace: '', pod: '', node: '', query: '', direction: '', protocol: '', action: '', host: '', port: '' };
export const pages = ['overview', 'connections', 'workloads', 'explain', 'pods', 'vms', 'investigate', 'flow-observe', 'health', 'path', 'drops', 'congestion', 'sysctl-audit', 'tuning', 'netdiag', 'node-resources', 'l7', 'deny-preview', 'deny-leases', 'netlink', 'bpf-attachments', 'ebpf-maps', 'detect', 'surfaces', 'tls-fingerprints', 'features', 'insights', 'topology', 'incidents', 'incident-timeline', 'what-changed', 'incident-bundle', 'network-risk', 'flow-drift', 'security-review', 'policy-coverage', 'policies', 'flows', 'ebpf', 'audit', 'report', 'scorecard', 'talkers', 'fleet', 'traffic', 'capture', 'metrics', 'metric-anomalies', 'metric-alerts', 'ai', 'handoff', 'slo', 'drop-reasons', 'listen-queues', 'process-integrity'] as const;
export type Route = { page: typeof pages[number]; scope: Scope };
export function readRoute(hash: string): Route {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const page = params.get('page') as Route['page'];
  const scope = { ...emptyScope };
  for (const key of Object.keys(scope) as (keyof Scope)[]) scope[key] = params.get(key) || '';
  return { page: pages.includes(page) ? page : 'overview', scope };
}
export function routeHash(page: Route['page'], scope: Scope): string {
  const params = new URLSearchParams({ page });
  for (const [key, value] of Object.entries(scope)) if (value) params.set(key, value);
  return '#' + params.toString();
}
export type NetworkEvent = {
  observedAt?: string; type?: string; hook?: string; direction?: string; protocol?: string;
  sourceIp?: string; destinationIp?: string; sourcePort?: number; destinationPort?: number;
  action?: string; reason?: string; namespace?: string; pod?: string; comm?: string; pid?: number; dnsQuery?: string;
};
export type Workload = { namespace?: string; pod?: string; node?: string; workloadKind?: string; workloadName?: string; labels?: Record<string, string> };
export type Agent = {
  node: string; stale?: boolean; ageSeconds?: number; observedAt?: string; mode?: string;
  hooks?: string[]; programs?: { name: string; attached: boolean }[]; workloads?: Workload[];
  events?: NetworkEvent[]; stats?: (Workload & { packets?: number; blocked?: number; destinationIp?: string })[];
};
export type EventRow = NetworkEvent & { node: string; stale: boolean; reportAt?: string; id: string };
export function matchesIdentity(row: Workload, scope: Scope) {
  return (!scope.namespace || row.namespace === scope.namespace) && (!scope.pod || row.pod === scope.pod) && (!scope.node || row.node === scope.node);
}
export function eventRows(agents: Agent[], scope: Scope): EventRow[] {
  const q = scope.query.toLowerCase().trim();
  return agents.flatMap(a => (a.events || []).map((e, index) => ({ ...e, node: a.node, stale: a.stale === true, reportAt: a.observedAt, id: `${a.node}:${index}` })))
    .filter(e => matchesIdentity(e, scope) && (!scope.direction || e.direction?.toLowerCase() === scope.direction.toLowerCase()) &&
      (!scope.protocol || e.protocol?.toUpperCase() === scope.protocol.toUpperCase()) && (!scope.action || e.action === scope.action) &&
      (!q || [e.sourceIp, e.destinationIp, e.pod, e.namespace, e.comm, e.dnsQuery, e.reason, e.node].some(v => v?.toLowerCase().includes(q))))
    .sort((a, b) => (Date.parse(b.observedAt || '') || 0) - (Date.parse(a.observedAt || '') || 0));
}
export function observedWorkloads(agents: Agent[], scope: Scope): Workload[] {
  const rows = new Map<string, Workload>();
  for (const a of agents) for (const w of [...(a.workloads || []), ...(a.stats || []), ...(a.events || [])]) {
    if (!w.namespace || !w.pod) continue;
    const row = { ...w, node: a.node };
    const key = JSON.stringify([a.node, w.namespace, w.pod]);
    if (!rows.has(key)) rows.set(key, row);
  }
  return [...rows.values()].filter(w => matchesIdentity(w, scope) && (!scope.query || [w.pod, w.namespace, w.node, w.workloadName].some(v => v?.toLowerCase().includes(scope.query.toLowerCase()))))
    .sort((a, b) => `${a.namespace}/${a.pod}/${a.node}`.localeCompare(`${b.namespace}/${b.pod}/${b.node}`));
}
export function explainEvent(event: NetworkEvent): { title: string; evidence: string; limitation: string } {
  const blocked = event.action === 'blocked';
  const passed = event.action === 'passed' || event.action === 'allowed' || event.action === 'observed';
  return {
    title: blocked ? 'Blocked at this Netra hook' : passed ? 'Not blocked at this Netra hook' : 'Outcome unavailable',
    evidence: event.reason ? `The event reports reason “${event.reason}” at ${event.hook || 'an unspecified hook'}.` : 'This event does not include a reason code.',
    limitation: blocked ? 'The event does not identify a stable rule ID or policy generation. Current rules cannot prove which historical rule caused this drop.' : 'This does not prove end-to-end delivery or an explicit allow rule. Other hooks or network devices may still block traffic.',
  };
}
export function coverage(agents: Agent[]) {
  return { reporting: agents.length, stale: agents.filter(a => a.stale === true).length,
    unknown: agents.filter(a => a.stale !== true && (!a.programs?.length || typeof a.stale !== 'boolean')).length,
    partial: agents.filter(a => a.stale === false && a.programs?.some(p => !p.attached)).length };
}
export function endpoint(ip?: string, port?: number) { return ip ? `${ip.includes(':') ? `[${ip}]` : ip}${port ? `:${port}` : ''}` : 'Unknown'; }

const CAPTURE_PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmpv6'];

/**
 * The capture filter a route asks for, checked so a hand-edited link cannot put junk in the form:
 * a protocol the capture form offers, a host that looks like an IP address, a port from 1 to 65535.
 * Anything else comes back empty.
 */
export function captureFilterFromScope(scope: Pick<Scope, 'protocol' | 'host' | 'port'>): { protocol: string; host: string; port: string } {
  const protocol = scope.protocol.trim().toLowerCase();
  const host = scope.host.trim();
  const port = scope.port.trim();
  const portNumber = /^\d{1,5}$/.test(port) ? Number(port) : 0;
  return {
    protocol: CAPTURE_PROTOCOLS.includes(protocol) ? protocol : '',
    host: host.length <= 45 && /^[0-9a-fA-F:.]+$/.test(host) && /[.:]/.test(host) ? host : '',
    port: portNumber >= 1 && portNumber <= 65535 ? String(portNumber) : '',
  };
}

/** The route patch that opens Capture filtered to one connection: its node, protocol and destination. */
export function captureScopeForEvent(event: Pick<NetworkEvent, 'protocol' | 'destinationIp' | 'destinationPort'> & { node?: string }): Partial<Scope> {
  return {
    node: event.node || '',
    protocol: String(event.protocol || '').toLowerCase(),
    host: event.destinationIp || '',
    port: event.destinationPort ? String(event.destinationPort) : '',
  };
}

/** Splits "10.0.0.5:443", "[2001:db8::1]:443", "10.0.0.5" or a bare IPv6 address into host and port. */
export function splitEndpoint(value: string): { host: string; port: string } {
  const v = (value || '').trim();
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(v);
  if (bracketed) return { host: bracketed[1], port: bracketed[2] };
  if (/^\[[^\]]+\]$/.test(v)) return { host: v.slice(1, -1), port: '' };
  const v4 = /^([^:]+):(\d+)$/.exec(v);
  if (v4) return { host: v4[1], port: v4[2] };
  return { host: v, port: '' };
}

/** The capture form's protocol name for an IP protocol number, or '' when the form has no such choice. */
export function protocolName(n: number | undefined): string {
  return ({ 1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'icmpv6' } as Record<number, string>)[n || 0] || '';
}

/** The route patch that opens Capture filtered to a drop finding: its node, protocol and destination. */
export function captureScopeForFinding(f: { node?: string; protocol?: number; dst?: string }): Partial<Scope> {
  const { host, port } = splitEndpoint(f.dst || '');
  return { node: f.node || '', protocol: protocolName(f.protocol), host, port };
}
