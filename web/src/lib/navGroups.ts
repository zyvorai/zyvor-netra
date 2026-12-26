// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import type { Route } from './investigation';

export type Page = Route['page'];

export type NavLink = { page: Page; label: string; blurb: string };
export type NavGroup = { label: string; page?: Page; children?: NavLink[] };

// Menu blurbs are deliberately shorter than each page's own pageHero lede in
// App.tsx (only a couple are identical), so the two are separate copy, not
// duplicates. navGroups.test.ts guards the structural invariants instead:
// every routable page is reachable from the menu and has a label and blurb.
export const navGroups: NavGroup[] = [
  { label: 'Overview', page: 'overview' },
  {
    label: 'Investigate',
    children: [
      { page: 'connections', label: 'Connections', blurb: 'Native eBPF events, workload context, and honest explanations of observed outcomes.' },
      { page: 'workloads', label: 'Workloads', blurb: 'Explore identities and network evidence reported by Netra agents.' },
      { page: 'pods', label: 'Pods', blurb: 'Kubernetes workloads resolved from Netra’s cgroup map.' },
      { page: 'vms', label: 'VMs', blurb: 'KubeVirt and host VMM processes Netra can attribute.' },
      { page: 'explain', label: 'Explain connection', blurb: 'Passive, read-only evidence from agent reports, one selector away.' },
      { page: 'investigate', label: 'Connection timeline', blurb: 'Fused DNS→flow→netlink→policy→drops timeline for a failed connection.' },
      { page: 'flow-observe', label: 'Flows', blurb: 'Flow history, RED, traces and profiles from Netra agents.' },
      { page: 'flows', label: 'Hubble stream', blurb: 'Live flows and verdicts from Hubble Relay. Needs Cilium with Hubble on.' },
      { page: 'traffic', label: 'Traffic', blurb: 'Namespace, protocol, port, and DNS breakdowns.' },
      { page: 'talkers', label: 'Top destinations', blurb: 'Top destination IPs by packet count.' },
      { page: 'capture', label: 'Capture', blurb: 'Filtered, time-bounded packet capture per node, live.' },
      { page: 'ai', label: 'Ask Netra', blurb: 'Read-only briefs, digest, drafts and the in-process agent graph.' },
    ],
  },
  {
    label: 'Network',
    children: [
      { page: 'health', label: 'Health', blurb: 'RTT, retransmits, RTOs, resets, and cleartext DNS latency from the kernel.' },
      { page: 'path', label: 'Connect latency', blurb: 'Measured active TCP establishment and cwnd/packets-out pressure.' },
      { page: 'drops', label: 'Drops', blurb: 'Kernel skb reasons, softnet pressure, policy-drop findings, and windowed kernel-network diagnostics — see also Congestion Map for where in the stack.' },
      { page: 'drop-reasons', label: 'Drops by reason', blurb: 'FastPath action/reason histogram from agent reports.' },
      { page: 'congestion', label: 'Congestion Map', blurb: 'A pictorial view of the Linux network stack, colored by where the cluster is congested right now.' },
      { page: 'listen-queues', label: 'Accept queues', blurb: 'TCP accept-queue depth and stack histogram pressure.' },
      { page: 'tuning', label: 'Tuning advisor', blurb: 'Where packets are lost from NIC to application, and which kernel or limit setting the evidence says to change.' },
      { page: 'netdiag', label: 'Network diagnostics', blurb: 'Link, MTU, TCP, routing, conntrack, clock, service and DNS problems, with what to do about each.' },
      { page: 'l7', label: 'HTTP & SNI', blurb: 'Best-effort SNI and HTTP Host from the datapath.' },
      { page: 'topology', label: 'Topology', blurb: 'The observed-traffic dependency graph, live and force-directed.' },
      { page: 'insights', label: 'Insights', blurb: 'Baselines, drift, and review-only remediation proposals.' },
    ],
  },
  {
    label: 'Datapath',
    children: [
      { page: 'bpf-attachments', label: 'BPF Attachments', blurb: 'Inventory of attached programs and hook drift.' },
      { page: 'ebpf-maps', label: 'eBPF Maps', blurb: 'Controller-desired map inventory under /sys/fs/bpf/netra.' },
      { page: 'netlink', label: 'Route & link changes', blurb: 'RTNL change recorder and findings — routes, links, neighbors.' },
      { page: 'sysctl-audit', label: 'Sysctl Audit', blurb: 'A flat, baseline-checked inventory of network hardening and tuning sysctls — security posture, IPv6, TCP lifecycle, conntrack timeouts, ARP/bridge — separate from Congestion Map’s evidence-correlated findings.' },
      { page: 'process-integrity', label: 'Process Integrity', blurb: 'Cap, netns and exe-hash drift on datapath-tracked processes. Comm/pid only.' },
      { page: 'node-resources', label: 'Node Resources', blurb: 'Per-node CPU, memory, and load average, plus per-workload cgroup CPU/memory usage — a "top"-like view, attributed to workloads rather than raw PIDs.' },
      { page: 'features', label: 'Features', blurb: 'Enable or disable install-time capabilities (DNS detect, auto-mitigate, AI, agent coverage).' },
    ],
  },
  {
    label: 'Metrics',
    children: [
      { page: 'metrics', label: 'Metrics', blurb: 'Per-second host, network, workload, app and eBPF charts, generated from what the agents collect.' },
      { page: 'metric-anomalies', label: 'Anomalies', blurb: 'Per-dimension ML anomaly rates, and “what changed here?” for any window.' },
      { page: 'metric-alerts', label: 'Metric Alerts', blurb: 'Threshold and anomaly-rate rules with hysteresis, silences and acknowledgements.' },
      { page: 'slo', label: 'SLO', blurb: 'Workload error-budget burn from observed series.' },
    ],
  },
  {
    label: 'Security',
    children: [
      { page: 'security-review', label: 'Security Review', blurb: 'Threat feed lifecycle, deny predicate review, and exact-workload security evidence.' },
      { page: 'incidents', label: 'Incidents', blurb: 'Health, drift, exposure, drops, and audit signals joined by shared source.' },
      { page: 'what-changed', label: 'What Changed', blurb: 'Changes then breaks in one order, with suspects and gaps.' },
      { page: 'incident-timeline', label: 'Incident Timeline', blurb: 'Chronological audit + health-signature narrative.' },
      { page: 'incident-bundle', label: 'Incident Bundle', blurb: 'Flight recorder: the last N minutes as one redacted, hash-chained file.' },
      { page: 'network-risk', label: 'Network Risk', blurb: 'Floods with a suggested deny, exhaustion forecasts, TLS posture and periodic egress.' },
      { page: 'flow-drift', label: 'Flow Drift', blurb: 'New and vanished dependencies and byte-rate surges versus flow history.' },
      { page: 'detect', label: 'Detect', blurb: 'DNS anomaly and scan/fan-out findings; GA detectors.' },
      { page: 'tls-fingerprints', label: 'TLS fingerprints', blurb: 'Typed JA3/JA4 risk board — SNI, ECH, rare fingerprints.' },
      { page: 'surfaces', label: 'Threat boards', blurb: 'JA3 risk, ECH blindness, DNS intel, exfil/lateral drafts, compliance.' },
      { page: 'ebpf', label: 'Firewall', blurb: 'Deny lists, DDoS shield, NetPol, and emergency controls in one place.' },
      { page: 'deny-preview', label: 'Deny Preview', blurb: 'Review-only blast radius for a proposed emergency deny against live counters or flow history.' },
      { page: 'deny-leases', label: 'Deny Leases', blurb: 'Leased deny rules from declarative denysets: expiring soon, lease timeline, safety rails.' },
      { page: 'policy-coverage', label: 'Policy Coverage', blurb: 'Workloads no Kubernetes NetworkPolicy restricts, with the public traffic seen.' },
      { page: 'policies', label: 'Policies', blurb: 'Plan and apply CiliumNetworkPolicy when CRDs are present.' },
      { page: 'audit', label: 'Audit', blurb: 'Controller audit trail for policy and datapath actions.' },
    ],
  },
  {
    label: 'Reports',
    children: [
      { page: 'report', label: 'Briefing', blurb: 'A point-in-time health, drift, and incident briefing.' },
      { page: 'handoff', label: 'Shift handoff', blurb: 'On-call shift pack: report, coverage, fleet, audit, drop reasons.' },
      { page: 'scorecard', label: 'Health score', blurb: 'Health, stale agents, and blocked events folded into a 0–100 board.' },
    ],
  },
  { label: 'Fleet', page: 'fleet' },
];

/** The menu without the pages that cannot show anything on this install. Hubble stream needs Hubble, so it goes while Hubble is switched off. */
export function visibleNavGroups(hubbleOff: boolean): NavGroup[] {
  if (!hubbleOff) return navGroups;
  return navGroups.map((g) => (g.children ? { ...g, children: g.children.filter((c) => c.page !== 'flows') } : g));
}

/** The controller version from /api/v1/status as "v0.33.0", or "" when it is missing, so the UI can say which build it is talking to. */
export function versionLabel(status: { version?: string } | undefined): string {
  const v = typeof status?.version === 'string' ? status.version.trim() : '';
  if (!v) return '';
  return v.startsWith('v') ? v : `v${v}`;
}

/** True when /api/v1/status says Hubble is off on purpose (`hubble: {enabled: false}`), not just unreachable (`hubbleError`). */
export function hubbleIsOff(status: { hubble?: { enabled?: boolean } } | undefined): boolean {
  return status?.hubble?.enabled === false;
}

/** Names these pages went by before they were renamed, and other words people search for them with. The menu shows the new label; search still finds the old one. */
export const NAV_ALIASES: Partial<Record<Page, string[]>> = {
  'flow-observe': ['flow observe', 'flow history', 'red', 'traces'],
  flows: ['hubble', 'relay', 'live flows', 'cilium flows'],
  surfaces: ['surfaces', 'p5', 'encrypted dns', 'shadow saas'],
  investigate: ['investigate', 'timeline', 'investigate connection'],
  explain: ['explain'],
  talkers: ['talkers', 'top talkers', 'destinations'],
  path: ['path', 'path diagnostics', 'latency', 'rtt'],
  netlink: ['netlink', 'rtnl', 'routes', 'links'],
  l7: ['l7', 'l7 metadata', 'http', 'sni', 'host header'],
  'tls-fingerprints': ['tls / ja3', 'ja3', 'ja4', 'tls'],
  'listen-queues': ['listen queues', 'listen', 'backlog'],
  tuning: ['tuning', 'tune', 'sysctl', 'ulimit', 'file descriptors', 'somaxconn', 'conntrack'],
  netdiag: ['netdiag', 'network diagnostics', 'mtu', 'link', 'bond', 'duplex', 'ndots', 'no endpoints', 'retransmit', 'rp_filter'],
  'drop-reasons': ['drop reasons', 'reasons'],
  handoff: ['handoff', 'on-call', 'oncall'],
  report: ['report', 'brief'],
  scorecard: ['scorecard', 'score'],
};
