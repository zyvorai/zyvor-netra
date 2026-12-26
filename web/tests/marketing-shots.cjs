// Marketing screenshots of the console on a SYNTHETIC lab dataset (no real cluster, names or IPs).
//
//   cd web && npx vite --port 5173 &
//   node tests/marketing-shots.cjs [overview ...]        # writes $NETRA_SHOTS_DIR/<shot>-<light|dark>.png
//
// Every /api call is answered from the fixtures below; counters grow on each call so the live
// rates (packets/s, DNS/s ...) are non-zero. Read-only: it only navigates.
const { chromium } = require('playwright');
const fs = require('node:fs');

const base = process.env.NETRA_WEB_URL || 'http://localhost:5173';
const out = process.env.NETRA_SHOTS_DIR || '/tmp/netra-marketing';
const SETTLE_MS = Number(process.env.NETRA_SHOTS_SETTLE_MS || 13000); // >2 pulse intervals so rates and sparklines fill

const NOW = () => new Date().toISOString();
let tick = 0;

const workloads = [
  ['shop/checkout', 482000], ['shop/cart', 391000], ['payments/ledger', 305000], ['data/postgres', 288000],
  ['shop/search', 214000], ['payments/gateway', 176000], ['monitoring/prometheus', 121000], ['data/redis', 98000],
].map(([name, count]) => ({ name, count }));

const f = (severity, layer, signal, explanation, recommendation, risk) => ({ severity, layer, signal, explanation, recommendation, risk });
const kernelNodes = [
  { node: 'edge-01', window: { warming: false }, findings: [
    f('warning', 'softnet-backlog', 'softnet_dropped', 'The NAPI backlog dropped packets: softirq processing is not keeping up on a busy queue.', 'Check RPS/RFS and net.core.netdev_max_backlog.', 'A longer backlog uses more memory and can add latency.') ] },
  { node: 'edge-02', window: { warming: false }, findings: [
    f('warning', 'tcp-connection-quality', 'retransmit_ratio', 'TCP retransmits are above the node baseline for payments/gateway.', 'Check the path to the upstream and the egress qdisc.', 'None for the checks: they only read counters.'),
    f('critical', 'tcp-listen', 'listen_overflows', 'The accept queue of payments/gateway overflowed: new connections were dropped before the app accepted them.', 'Raise the listen backlog or scale the workload.', 'A longer queue does not fix a slow accept loop.') ] },
  { node: 'edge-03', window: { warming: false }, findings: [] },
];

const dropsData = {
  summary: { kernelDropEvents: 214, softnetDropped: 31, rxDropped: 0, txDropped: 6, qdiscDrops: 12, anomalies: [] },
  nodes: [],
};
const diagData = {
  summary: { policyDropPackets: 87, conntrackEntries: 18_420, exactFindings: 2, probableFindings: 1, text: 'Most drops come from one source: payments/gateway on edge-02 is hitting the accept queue limit, and one policy denies shop/checkout to data/redis.' },
  findings: [
    { code: 'policy-deny', confidence: 'exact', src: '10.42.1.17', dst: '10.42.3.40:6379', explanation: 'shop/checkout was denied by egress policy checkout-egress.', suggestion: 'Add data/redis:6379 to the policy, or confirm the deny is intended.', attributionState: 'attributed', comm: 'checkout', pid: 4182, namespace: 'shop', pod: 'checkout-6d9f7c8b5-x4k2p' },
    { code: 'listen-overflow', confidence: 'exact', src: '10.96.4.21', dst: '10.42.2.9:8443', explanation: 'The accept queue of payments/gateway overflowed.', suggestion: 'Raise the listen backlog or scale the workload.', attributionState: 'attributed', comm: 'gateway', pid: 3377, namespace: 'payments', pod: 'gateway-5b8c7f9d6-t7v5c' },
    { code: 'conntrack-pressure', confidence: 'probable', src: '10.42.1.23', dst: '10.96.1.14:6379', explanation: 'Conntrack table is at 71% on edge-01.', suggestion: 'Check nf_conntrack_max and short-lived connection churn.', attributionState: 'unattributable-ingress' },
  ],
};
const dropInfoData = {
  totals: { drops: 214 }, nodesNotReporting: 0,
  reasons: [{ reason: 'NETFILTER_DROP', count: 96 }, { reason: 'TCP_LISTEN_OVERFLOW', count: 71 }, { reason: 'SOCKET_RCVBUFF', count: 28 }, { reason: 'NO_SOCKET', count: 19 }],
  flows: [
    { src: '10.42.1.17', srcPort: 51822, dst: '10.42.3.40', dstPort: 6379, reason: 'NETFILTER_DROP', node: 'edge-01', location: 'nf_hook_slow', count: 54 },
    { src: '10.96.4.21', srcPort: 40112, dst: '10.42.2.9', dstPort: 8443, reason: 'TCP_LISTEN_OVERFLOW', node: 'edge-02', location: 'tcp_v4_syn_recv_sock', count: 71 },
  ],
};
const tcpEventsData = { events: [
  { type: 'retransmit', node: 'edge-02', comm: 'gateway', dst: '10.96.4.21:5432', count: 41 },
  { type: 'reset-sent', node: 'edge-02', comm: 'gateway', dst: '10.96.4.21:8443', count: 12 },
  { type: 'state', node: 'edge-01', comm: 'checkout', dst: '10.96.2.8:8443', count: 5 },
] };

const pods = [
  ['shop', 'checkout-6d9f7c8b5-x4k2p', 'edge-01', '10.42.1.17'], ['shop', 'cart-7c5b9d6f4-m8q2n', 'edge-01', '10.42.1.23'],
  ['payments', 'gateway-5b8c7f9d6-t7v5c', 'edge-02', '10.42.2.9'], ['payments', 'ledger-0', 'edge-02', '10.42.2.31'],
  ['data', 'postgres-0', 'edge-03', '10.42.3.12'], ['data', 'redis-6f8d4b7c9-j2w6h', 'edge-03', '10.42.3.40'],
  ['monitoring', 'prometheus-0', 'edge-03', '10.42.3.7'],
].map(([namespace, name, node, podIP]) => ({ namespace, name, node, podIP, phase: 'Running', running: true, lockedDown: false }));
const podList = pods;

const pathRow = (ns, pod, ip, port, out, cwnd, lost, retr, total, deliv, mss) => ({ namespace: ns, pod, remoteIp: ip, remotePort: port, packetsOut: out, sendCwnd: cwnd, lostOut: lost, retransOut: retr, totalRetrans: total, rateDelivered: deliv, rateIntervalUs: 1_000_000, mss });
const pathData = {
  summary: {
    connectionsMeasured: 18_420, averageConnectUs: 1_840, maxConnectUs: 96_000, congestedFlows: 3, lostOut: 4, retransOut: 31, packetsOut: 412,
    anomalies: [
      { kind: 'cwnd_pressure', severity: 'warning', subject: 'payments/gateway-5b8c7f9d6-t7v5c', message: '3 flows are using more than 90% of their congestion window toward 10.96.4.21:5432.' },
      { kind: 'retransmit_burst', severity: 'warning', subject: 'shop/checkout-6d9f7c8b5-x4k2p', message: 'Retransmits out grew 6x over the last minute toward 10.96.2.8:8443.' },
    ],
  },
  pressure: [
    pathRow('payments', 'gateway-5b8c7f9d6-t7v5c', '10.96.4.21', 5432, 58, 62, 3, 9, 41, 8_400, 1448),
    pathRow('shop', 'checkout-6d9f7c8b5-x4k2p', '10.96.2.8', 8443, 31, 80, 1, 14, 63, 12_900, 1448),
    pathRow('shop', 'cart-7c5b9d6f4-m8q2n', '10.96.1.14', 6379, 12, 90, 0, 2, 7, 21_300, 1448),
    pathRow('data', 'postgres-0', '10.42.2.31', 6432, 9, 120, 0, 0, 2, 18_700, 1448),
  ],
  connect: [
    ['payments', 'gateway-5b8c7f9d6-t7v5c', '10.96.4.21', 5432, 3_204, 2_100, 38_000], ['shop', 'checkout-6d9f7c8b5-x4k2p', '10.96.2.8', 8443, 5_881, 1_700, 22_000],
    ['shop', 'cart-7c5b9d6f4-m8q2n', '10.96.1.14', 6379, 4_410, 480, 3_100], ['data', 'redis-6f8d4b7c9-j2w6h', '10.42.3.7', 9090, 1_906, 920, 9_800],
  ].map(([namespace, pod, remoteIp, remotePort, established, avg, max]) => ({ namespace, pod, remoteIp, remotePort, established, totalLatencyUs: established * avg, maxLatencyUs: max })),
};

// --- Synthetic capture feed: real Ethernet/IPv4/TCP|UDP bytes in Netra's capture wire format ---
const ip4 = (s) => s.split('.').map(Number);
function packet({ src, dst, sport, dport, proto = 6, flags = 0x10, seq = 1000, ack = 1, payload = Buffer.alloc(0) }) {
  const l4 = proto === 6
    ? Buffer.concat([Buffer.from([sport >> 8, sport & 255, dport >> 8, dport & 255]), Buffer.from([(seq >>> 24) & 255, (seq >>> 16) & 255, (seq >>> 8) & 255, seq & 255, (ack >>> 24) & 255, (ack >>> 16) & 255, (ack >>> 8) & 255, ack & 255, 0x50, flags, 0x01, 0xf4, 0, 0, 0, 0]), payload])
    : Buffer.concat([Buffer.from([sport >> 8, sport & 255, dport >> 8, dport & 255, (8 + payload.length) >> 8, (8 + payload.length) & 255, 0, 0]), payload]);
  const total = 20 + l4.length;
  const ip = Buffer.from([0x45, 0, total >> 8, total & 255, 0x1c, 0x46, 0x40, 0, 64, proto, 0, 0, ...ip4(src), ...ip4(dst)]);
  const eth = Buffer.from([0x02, 0x42, 0x0a, 0x2a, 0x03, 0x0c, 0x02, 0x42, 0x0a, 0x2a, 0x02, 0x09, 0x08, 0x00]);
  return Buffer.concat([eth, ip, l4]);
}
function frame(tNs, dir, proto, pkt) {
  const h = Buffer.alloc(20);
  h.writeBigInt64LE(BigInt(tNs), 0); h.writeUInt32LE(pkt.length, 8); h.writeUInt32LE(pkt.length, 12);
  h.writeUInt8(dir, 16); h.writeUInt8(2, 17); h.writeUInt8(proto, 18);
  return Buffer.concat([h, pkt]);
}
function captureFrames() {
  const GW = '10.42.2.9', PG = '10.42.3.12', CO = '10.42.1.17', DNS = '10.96.0.10';
  const t0 = Date.now() * 1e6 - 9e9;
  const sql = Buffer.from('Q\x00\x00\x00\x2eSELECT balance FROM accounts WHERE id = $1;\x00', 'latin1');
  const dnsq = Buffer.from('1234010000010000000000000667617465776179087061796d656e747303737663076c6f63616c0000010001', 'hex');
  const seq = [
    [GW, PG, 44012, 5432, 6, 0x02, 0, 0, 1], [PG, GW, 5432, 44012, 6, 0x12, 0, 1, 0], [GW, PG, 44012, 5432, 6, 0x10, 1, 1, 1],
    [GW, PG, 44012, 5432, 6, 0x18, 1, 1, 1, sql], [PG, GW, 5432, 44012, 6, 0x10, 1, 1 + sql.length, 0],
    [CO, DNS, 53011, 53, 17, 0, 0, 0, 1, dnsq], [GW, PG, 44012, 5432, 6, 0x18, 1 + sql.length, 1, 1, sql], [PG, GW, 5432, 44012, 6, 0x10, 1, 1 + 2 * sql.length, 0],
    [CO, '10.96.2.8', 51822, 8443, 6, 0x02, 0, 0, 1], ['10.96.2.8', CO, 8443, 51822, 6, 0x12, 0, 1, 0], [CO, '10.96.2.8', 51822, 8443, 6, 0x10, 1, 1, 1],
    [GW, PG, 44012, 5432, 6, 0x18, 1 + 2 * sql.length, 1, 1, sql], [PG, GW, 5432, 44012, 6, 0x10, 1, 1 + 3 * sql.length, 0],
  ];
  const out = [];
  for (let i = 0; i < 36; i++) {
    const [src, dst, sport, dport, proto, flags, seqn, ack, dir, payload] = seq[i % seq.length];
    const pkt = packet({ src, dst, sport, dport, proto, flags, seq: seqn + i * 7, ack: ack || 1, payload: payload || Buffer.alloc(0) });
    out.push(frame(t0 + i * 230_000_000, dir ? 1 : 0, proto, pkt));
  }
  return out;
}

function fixtures() {
  tick += 1;
  // Deterministic wobble so the sparklines look like traffic, not a ruler.
  const cum = (per) => { let t = 0; for (let i = 1; i <= tick; i++) t += per * 5 * (1 + 0.28 * Math.sin(i * 1.7) + 0.12 * Math.sin(i * 0.6)); return t; };
  const packets = 41_000_000 + cum(18_400);
  return {
    '/api/v1/session': {},
    '/api/v1/whoami': { user: 'admin', role: 'admin' },
    '/api/v1/status': { fastPath: { mode: 'observe', shield: { mode: 'audit' } }, agents: 3, staleAgents: 0 },
    '/api/v1/ebpf/summary': {
      packets, bytes: 52_000_000_000 + cum(9_600_000), dnsQueries: 880_000 + cum(310), blocked: 1_204 + cum(2),
      topWorkloads: workloads,
      hooks: { cgroup_skb: 3, sockops: 3, tcp_events: 3, kfree_skb: 3, dns: 3 },
    },
    '/api/v1/ebpf/health': { summary: { healthScore: 91, dnsFailures: 7, estimatedConnectFailures: 2, anomalies: [] } },
    '/api/v1/ebpf/l7': { summary: { tlsHandshakes: 120_400, httpRequests: 48_100, connectBlocked: 0 } },
    '/api/v1/insights/summary': { driftFindings: 2, rateDriftFindings: 1, highExposure: 0 },
    '/api/v1/ebpf/path': pathData,
    '/api/v1/ebpf/drops': dropsData,
    '/api/v1/ebpf/diagnose': diagData,
    '/api/v1/ebpf/drop-info': dropInfoData,
    '/api/v1/ebpf/tcp-events': tcpEventsData,
    '/api/v1/features': { summary: { on: 14, off: 6 } },
    '/api/v1/ebpf/dns-findings': { findings: [] },
    '/api/v1/ebpf/scan-findings': { findings: [] },
    '/api/v1/ebpf/tls-fingerprints': { fingerprints: [], stats: { uniqueJa3: 23 } },
    '/api/v1/incidents': { items: [], count: 0 },
    '/api/v1/metrics/alerts': { active: [{ id: 'a1', rule: 'workload_srtt_high', node: 'edge-02', status: 'warning', info: 'payments/gateway smoothed RTT is 3.1x its baseline' }], stats: { warning: 1, critical: 0 } },
    '/api/v1/metrics/anomalies': { nodes: [], anomalyRate: 0 },
    '/api/v1/ebpf/kernel-network': { summary: { nodes: 3, findings: 3, critical: 1, warnings: 2, warming: 0 }, nodes: kernelNodes },
    '/api/v1/ai/digest': { severity: 'warning', headline: 'Retransmits on payments/gateway are 3x baseline on edge-02.', changed: true, fingerprint: '03cbeb' },
    '/api/v1/ai/status': {},
    '/api/v1/fleet': { nodes: [{ node: 'edge-01' }, { node: 'edge-02' }, { node: 'edge-03' }] },
    '/api/v1/capture/status': { active: [] },
    '/api/v1/vms': { items: [] },
    '/api/v1/policies': { items: [
      { metadata: { name: 'checkout-egress', namespace: 'shop' } }, { metadata: { name: 'ledger-ingress', namespace: 'payments' } },
      { metadata: { name: 'postgres-allow', namespace: 'data' } },
    ] },
    '/api/v1/policies/gitops/status': { dir: '/etc/netra/policies', autoApply: false, lastRun: new Date(Date.now() - 4 * 60_000).toISOString(), loadErrors: [], manifests: [
      { path: 'shop/checkout-egress.yaml', namespace: 'shop', name: 'checkout-egress', drifted: false, applied: true, note: 'in sync with the cluster' },
      { path: 'payments/ledger-ingress.yaml', namespace: 'payments', name: 'ledger-ingress', drifted: false, applied: true, note: 'in sync with the cluster' },
      { path: 'data/postgres-allow.yaml', namespace: 'data', name: 'postgres-allow', drifted: true, applied: false, note: 'live policy differs from the manifest', plan: { risk: 'low' } },
    ] },
    '/api/v1/policies/plan': {
      plan: { risk: 'medium', exists: true, selectorChanged: false,
        changes: ['Adds egress to payments/ledger on TCP 8080', 'Keeps DNS egress to kube-dns on UDP 53'],
        warnings: ['This policy puts shop/checkout into egress default-deny: any destination not listed will be dropped.'],
        addedDestinations: ['payments/ledger:8080'], removedDestinations: [] },
      dryRun: { passed: true },
      receipt: { token: 'lab', expiresAt: new Date(Date.now() + 5 * 60_000).toISOString() },
    },
    '/api/v1/policies/simulate': {
      namespace: 'shop', name: 'checkout-egress', governedSources: 2,
      caveat: 'Evidence from observed edges only. Not a substitute for Preflight and not a guarantee for unobserved traffic.',
      results: [
        { source: 'shop/checkout', target: 'payments/ledger', protocol: 'TCP', port: 8080, verdict: 'allowed', reason: 'matches the new egress rule' },
        { source: 'shop/checkout', target: 'kube-system/kube-dns', protocol: 'UDP', port: 53, verdict: 'allowed', reason: 'DNS egress is kept' },
        { source: 'shop/checkout', target: 'data/redis', protocol: 'TCP', port: 6379, verdict: 'denied', reason: 'observed 4,310 times in the last hour; no egress rule covers it' },
        { source: 'shop/cart', target: 'data/postgres', protocol: 'TCP', port: 5432, verdict: 'unverified', reason: 'destination is outside the observed namespace set' },
      ],
    },
    '/api/v1/ai/congestion-brief': { headline: 'The accept queue on payments/gateway is overflowing.', severity: 'critical', summary: 'New connections to payments/gateway on edge-02 are being dropped before the app accepts them, and TCP retransmits are rising on the same node. edge-01 shows softirq backlog drops. edge-03 is clean.' },
    '/api/v1/listen-queues': { items: [] },
    '/api/v1/tuning': require('./fixtures/tuning.json'),
    '/api/v1/ebpf/stack-histograms': {},
    '/api/v1/pods': { items: podList },
  };
}

async function startCapture(page) {
  await page.locator('label:has-text("Node") select').first().selectOption('edge-02');
  await page.getByRole('button', { name: 'Add node' }).click();
  await page.locator('label:has-text("Protocol") select').first().selectOption('tcp');
  await page.getByRole('button', { name: 'Start capture' }).click();
  await page.waitForTimeout(4500); // let the mock feed deliver its frames
}
async function scrollToRows(page) {
  await page.locator('section.card', { hasText: /live view/i }).first().scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, -100));
  await page.waitForTimeout(500);
}

const ago = (sec) => new Date(Date.now() - sec * 1000).toISOString();
const evt = (sec, o) => ({ observedAt: ago(sec), type: 'conn', hook: 'cgroup/connect4', direction: 'egress', protocol: 'TCP', action: 'passed', ...o });
function readmeAgents() {
  const mk = (node, events) => ({ node, stale: false, ageSeconds: 3, observedAt: ago(3), mode: 'observe',
    hooks: ['cgroup/connect4', 'sockops'], programs: [{ name: 'connect4', attached: true }, { name: 'sockops', attached: true }], workloads: [], events, stats: [] });
  return { items: [
    mk('edge-01', [
      evt(4, { namespace: 'shop', pod: 'checkout-6d9f7c8b5-x4k2p', comm: 'checkout', pid: 4182, sourceIp: '10.42.1.17', sourcePort: 51822, destinationIp: '10.42.3.40', destinationPort: 6379, action: 'blocked', reason: 'egress policy checkout-egress', hook: 'cgroup/skb/egress' }),
      evt(9, { namespace: 'shop', pod: 'checkout-6d9f7c8b5-x4k2p', comm: 'checkout', pid: 4182, sourceIp: '10.42.1.17', sourcePort: 44310, destinationIp: '10.96.2.8', destinationPort: 8443 }),
      evt(13, { namespace: 'shop', pod: 'cart-7c4b9d6f8-m2q9z', comm: 'cart', pid: 3921, sourceIp: '10.42.1.23', sourcePort: 38214, destinationIp: '10.96.1.14', destinationPort: 6379 }),
      evt(21, { namespace: 'shop', pod: 'web-5f6d8c7b9-hn6rj', comm: 'nginx', pid: 2210, direction: 'ingress', sourceIp: '10.42.0.5', sourcePort: 53110, destinationIp: '10.42.1.9', destinationPort: 443, hook: 'cgroup/skb/ingress' }),
      evt(34, { namespace: 'shop', pod: 'cart-7c4b9d6f8-m2q9z', comm: 'cart', pid: 3921, protocol: 'UDP', sourceIp: '10.42.1.23', sourcePort: 41233, destinationIp: '10.96.0.10', destinationPort: 53, dnsQuery: 'redis.data.svc.cluster.local', type: 'dns' }),
    ]),
    mk('edge-02', [
      evt(6, { namespace: 'payments', pod: 'gateway-5b8c7f9d6-t7v5c', comm: 'gateway', pid: 3377, direction: 'ingress', sourceIp: '10.96.4.21', sourcePort: 40112, destinationIp: '10.42.2.9', destinationPort: 8443, action: 'blocked', reason: 'TCP_LISTEN_OVERFLOW', hook: 'kfree_skb' }),
      evt(11, { namespace: 'payments', pod: 'gateway-5b8c7f9d6-t7v5c', comm: 'gateway', pid: 3377, sourceIp: '10.42.2.9', sourcePort: 36644, destinationIp: '10.96.4.21', destinationPort: 5432 }),
      evt(17, { namespace: 'payments', pod: 'ledger-6b7f5d8c9-k8x4d', comm: 'ledger', pid: 2765, sourceIp: '10.42.2.14', sourcePort: 47102, destinationIp: '10.96.4.21', destinationPort: 5432 }),
      evt(26, { namespace: 'payments', pod: 'gateway-5b8c7f9d6-t7v5c', comm: 'gateway', pid: 3377, protocol: 'UDP', sourceIp: '10.42.2.9', sourcePort: 50911, destinationIp: '10.96.0.10', destinationPort: 53, dnsQuery: 'ledger.payments.svc.cluster.local', type: 'dns' }),
    ]),
    mk('edge-03', [
      evt(8, { namespace: 'data', pod: 'postgres-0', comm: 'postgres', pid: 1530, direction: 'ingress', sourceIp: '10.42.2.14', sourcePort: 47102, destinationIp: '10.42.3.30', destinationPort: 5432, hook: 'cgroup/skb/ingress' }),
      evt(15, { namespace: 'data', pod: 'redis-0', comm: 'redis-server', pid: 1488, direction: 'ingress', sourceIp: '10.42.1.23', sourcePort: 38214, destinationIp: '10.42.3.40', destinationPort: 6379, hook: 'cgroup/skb/ingress' }),
      evt(19, { namespace: 'monitoring', pod: 'prometheus-0', comm: 'prometheus', pid: 1902, sourceIp: '10.42.3.12', sourcePort: 58231, destinationIp: '10.42.1.17', destinationPort: 9100 }),
    ]),
  ] };
}
function readmeRules() {
  const at = ago(3600);
  return { items: [
    { id: 'r1', type: 'cidr', cidr: '203.0.113.0/24', direction: 'egress', createdBy: 'oncall', createdAt: at },
    { id: 'r2', type: 'port', protocol: 'tcp', port: 23, direction: 'ingress', createdBy: 'oncall', createdAt: at },
    { id: 'r3', type: 'dns', value: 'telemetry.example.invalid', direction: 'egress', createdBy: 'secops', createdAt: at },
    { id: 'r4', type: 'sni', value: '*.paste-site.example.invalid', direction: 'egress', createdBy: 'secops', createdAt: at },
    { id: 'r5', type: 'rate', destination: '198.51.100.20', pps: 2000, bps: 0, createdBy: 'oncall', createdAt: at },
  ] };
}
function readmeConfig() {
  return { mode: 'enforce', enforceUntil: new Date(Date.now() + 14 * 60000).toISOString(), scopeMode: 'selected',
    shield: { mode: 'audit', protectAll: false, protectedIpv4: ['10.42.2.9', '10.42.2.14'] },
    netPolV2Enabled: true, netPolRules: [{}, {}, {}, {}, {}, {}], netPolDefaultDenies: [{}, {}] };
}
function readmeHistory() {
  const r = (sec, ns, pod, peer, port, app, comm, pid, packets, blocked) => ({ observedAt: ago(sec), namespace: ns, pod, peer, port, appProtocol: app, protocol: 'tcp', comm, pid, packets, blocked, bytes: packets * 700 });
  return { records: [
    r(20, 'shop', 'checkout-6d9f7c8b5-x4k2p', '10.96.2.8', 8443, 'https', 'checkout', 4182, 1840, 0),
    r(25, 'shop', 'checkout-6d9f7c8b5-x4k2p', '10.42.3.40', 6379, 'redis', 'checkout', 4182, 96, 54),
    r(40, 'shop', 'cart-7c4b9d6f8-m2q9z', '10.96.1.14', 6379, 'redis', 'cart', 3921, 5210, 0),
    r(52, 'payments', 'gateway-5b8c7f9d6-t7v5c', '10.96.4.21', 5432, 'postgres', 'gateway', 3377, 3902, 0),
    r(61, 'payments', 'ledger-6b7f5d8c9-k8x4d', '10.96.4.21', 5432, 'postgres', 'ledger', 2765, 2744, 0),
    r(75, 'shop', 'web-5f6d8c7b9-hn6rj', '10.42.0.5', 53110, 'https', 'nginx', 2210, 8820, 0),
    r(90, 'shop', 'cart-7c4b9d6f8-m2q9z', '10.96.0.10', 53, 'dns', 'cart', 3921, 312, 0),
    r(118, 'monitoring', 'prometheus-0', '10.42.1.17', 9100, 'http', 'prometheus', 1902, 640, 0),
  ], limitations: [] };
}
const readmeFx = () => ({
  '/api/v1/agents': readmeAgents(), '/api/v1/ebpf/rules': readmeRules(), '/api/v1/ebpf/config': readmeConfig(), '/api/v1/flows/history': readmeHistory(),
});

// Recorded flow (not a still): a Congestion Map finding to a live, decoded capture on the offending node.
// Read-only: it selects a stage, opens a capture and expands a row. It never applies anything.
async function congestionToCapture(page) {
  const wait = (ms) => page.waitForTimeout(ms);
  await wait(1800);
  await page.locator('section.card', { hasText: 'Where the stack is under pressure' }).first().scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, -90));
  await wait(2200);
  await page.locator('.stage-cell.critical .stage-cell-body').first().click();
  await wait(1200);
  await page.locator('section.card', { hasText: 'STAGE DETAIL' }).first().scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, -90));
  await wait(2600);
  await page.getByRole('button', { name: /Capture on edge-0\d/ }).first().click();
  await wait(1800);
  try { await page.locator('label:has-text("Protocol") select').first().selectOption('tcp'); } catch (e) {}
  await wait(600);
  await page.getByRole('button', { name: 'Start capture' }).click();
  await wait(1200);
  await page.locator('section.card', { hasText: /live view/i }).first().scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, -100));
  await wait(4200);
  await page.locator('.flowrow.capture').nth(3).click();
  await wait(2800);
}

const SHOTS = {
  demo: { hash: '#page=congestion', video: true, ws: true, after: congestionToCapture },
  login: { hash: '#page=overview', noToken: true, clip: { x: 0, y: 0, width: 1440, height: 1010 },
    after: async (page) => { await page.addStyleTag({ content: 'html{overflow:hidden!important}' });
      await page.evaluate(() => { document.querySelectorAll('code').forEach((c) => { if (/localhost/.test(c.textContent)) c.textContent = 'netra.example.internal'; }); });
      await page.waitForTimeout(400); } },
  policies: { hash: '#page=policies', clip: { x: 0, y: 0, width: 1440, height: 900 }, fixtures: readmeFx },
  // name -> { hash, clip: {x,y,width,height} } at a 1440x1010 viewport
  overview: { hash: '#page=overview', clip: { x: 0, y: 0, width: 1440, height: 1010 } },
  congestion: {
    hash: '#page=congestion',
    clip: { x: 0, y: 0, width: 1440, height: 900 },
    // The ingress/egress stack diagram sits below the summary cards.
    after: async (page) => { await page.locator('section.card', { hasText: 'Where the stack is under pressure' }).first().scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -110)); await page.waitForTimeout(800); },
  },
  path: { hash: '#page=path', clip: { x: 0, y: 0, width: 1440, height: 900 } },
  capture: {
    hash: '#page=capture',
    ws: true,
    clip: { x: 0, y: 0, width: 1440, height: 900 },
    after: async (page) => { await startCapture(page); await scrollToRows(page); },
  },
  decode: {
    hash: '#page=capture',
    ws: true,
    clip: { x: 0, y: 0, width: 1440, height: 900 },
    // Expand one TCP row (the SQL query packet) to show the layered decode. Display only.
    after: async (page) => {
      await startCapture(page);
      await page.locator('.flowrow.capture').nth(3).click();
      await page.waitForTimeout(800);
      await page.locator('.flowrow.capture').nth(3).evaluate((el) => el.scrollIntoView({ block: 'start' }));
      await page.evaluate(() => window.scrollBy(0, -130));
      await page.waitForTimeout(500);
    },
  },
  preview: {
    hash: '#page=policies',
    clip: { x: 0, y: 0, width: 1440, height: 900 },
    // Run the two read-only evaluations (Preflight and Simulate). Apply is never clicked.
    after: async (page) => {
      await page.getByRole('button', { name: 'Preflight', exact: true }).first().click();
      await page.waitForTimeout(700);
      await page.getByRole('button', { name: 'Simulate against observed traffic' }).click();
      await page.waitForTimeout(900);
      await page.locator('section.card', { hasText: 'Preflight plan' }).first().evaluate((el) => el.scrollIntoView({ block: 'start' }));
      await page.evaluate(() => window.scrollBy(0, -130));
      await page.waitForTimeout(500);
    },
  },
  tuning: { hash: '#page=tuning', clip: { x: 0, y: 0, width: 1440, height: 1010 }, full: true },
  drops: { hash: '#page=drops', clip: { x: 0, y: 0, width: 1440, height: 900 } },
  connections: { hash: '#page=connections', clip: { x: 0, y: 0, width: 1440, height: 900 }, fixtures: readmeFx, after: async (page) => { await page.locator('section.card', { hasText: 'Native connections' }).first().scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -66)); await page.waitForTimeout(600); } },
  history: { hash: '#page=flow-observe', clip: { x: 0, y: 0, width: 1440, height: 900 }, fixtures: readmeFx, after: async (page) => { await page.locator('section.card', { hasText: 'FLOW HISTORY' }).first().scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -66)); await page.waitForTimeout(600); } },
  firewall: { hash: '#page=ebpf', clip: { x: 0, y: 0, width: 1440, height: 900 }, fixtures: readmeFx },
  lockdown: {
    hash: '#page=pods',
    clip: { x: 0, y: 0, width: 1440, height: 900 },
    // Select a pod so the Entity panel with Lock down / Unlock / Preflight is showing. Nothing is submitted.
    after: async (page) => { await page.locator('.list button').first().click(); await page.waitForTimeout(1500); await page.locator('section.card', { hasText: 'Entity' }).first().scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -140)); await page.waitForTimeout(600); },
  },
};

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(SHOTS);
  const browser = await chromium.launch({ headless: true, executablePath: process.env.NETRA_CHROMIUM_EXECUTABLE || undefined, args: ['--no-sandbox'] });
  for (const theme of ['light', 'dark']) {
    for (const name of names) {
      const shot = SHOTS[name];
      tick = 0;
      const ctx = await browser.newContext(shot.video
        ? { viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1, colorScheme: theme }
        : { viewport: { width: 1440, height: 1010 }, deviceScaleFactor: 2, colorScheme: theme });
      await ctx.addInitScript(([t, noToken]) => {
        if (!noToken) localStorage.setItem('netra-token', 'lab');
        localStorage.setItem('netra-appearance', t);
      }, [theme, !!shot.noToken]);
      await ctx.route('**/api/**', (route) => {
        const p = new URL(route.request().url()).pathname;
        let body = ({ ...fixtures(), ...(shot.fixtures ? shot.fixtures() : {}) })[p];
        const m = p.match(/^\/api\/v1\/workloads\/pod\/([^/]+)\/([^/]+)$/);
        if (m) {
          const pod = pods.find((x) => x.namespace === decodeURIComponent(m[1]) && x.name === decodeURIComponent(m[2])) || pods[0];
          body = { ...pod, labels: { app: pod.name.split('-')[0] }, containers: [{ name: 'app', ready: true }], defaultContainer: 'app',
            recommendedSelector: { app: pod.name.split('-')[0] }, lockdownPolicy: '', lockedDown: false, policies: [] };
        }
        if (shot.noToken) return route.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"unauthorized"}' });
        if (body === undefined) return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
      });
      const page = await ctx.newPage();
      if (shot.ws) {
        await page.routeWebSocket(/capture\/ws/, (ws) => {
          const frames = captureFrames();
          frames.forEach((f, i) => setTimeout(() => ws.send(f), 150 + i * 60));
        });
      }
      await page.goto(`${base}/${shot.hash}`);
      await page.waitForTimeout(SETTLE_MS);
      if (shot.video) {
        // Playwright's own video needs a separate ffmpeg download, so grab frames and let the caller assemble them.
        const dir = `${out}/frames-${name}-${theme}`;
        fs.rmSync(dir, { recursive: true, force: true });
        fs.mkdirSync(dir, { recursive: true });
        let grabbing = true, n = 0;
        const t0 = Date.now();
        const grab = (async () => { while (grabbing) { await page.screenshot({ path: `${dir}/f${String(n++).padStart(5, '0')}.png` }); } })();
        await shot.after(page);
        grabbing = false;
        await grab;
        const fps = (n / ((Date.now() - t0) / 1000)).toFixed(2);
        fs.writeFileSync(`${dir}/fps.txt`, fps);
        console.log('wrote', dir, n, 'frames at', fps, 'fps');
        await ctx.close();
        continue;
      }
      if (shot.after) await shot.after(page);
      const file = `${out}/${name}-${theme}.png`;
      await page.screenshot(shot.full ? { path: file, fullPage: true } : { path: file, clip: shot.clip });
      console.log('wrote', file);
      await ctx.close();
    }
  }
  await browser.close();
})();
