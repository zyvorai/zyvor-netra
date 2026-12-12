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

const kernelNodes = ['edge-01', 'edge-02', 'edge-03'].map((node, i) => ({
  node,
  window: { warming: false },
  findings: i === 1
    ? [{ severity: 'warning', layer: 'tcp-connection-quality', signal: 'retransmit_ratio', explanation: 'TCP retransmits are above the node baseline for payments/gateway.', recommendation: 'Check the path to the upstream and the egress qdisc.' }]
    : [],
}));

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
    '/api/v1/ebpf/path': { summary: { congestedFlows: 0, lostOut: 4, retransOut: 31, anomalies: [] } },
    '/api/v1/ebpf/drops': { summary: { kernelDropEvents: 0, anomalies: [] } },
    '/api/v1/features': { summary: { on: 14, off: 6 } },
    '/api/v1/ebpf/dns-findings': { findings: [] },
    '/api/v1/ebpf/scan-findings': { findings: [] },
    '/api/v1/ebpf/tls-fingerprints': { fingerprints: [], stats: { uniqueJa3: 23 } },
    '/api/v1/incidents': { items: [], count: 0 },
    '/api/v1/metrics/alerts': { active: [{ id: 'a1', rule: 'workload_srtt_high', node: 'edge-02', status: 'warning', info: 'payments/gateway smoothed RTT is 3.1x its baseline' }], stats: { warning: 1, critical: 0 } },
    '/api/v1/metrics/anomalies': { nodes: [], anomalyRate: 0 },
    '/api/v1/ebpf/kernel-network': { summary: {}, nodes: kernelNodes },
    '/api/v1/ai/digest': { severity: 'warning', headline: 'Retransmits on payments/gateway are 3x baseline on edge-02.', changed: true, fingerprint: '03cbeb' },
    '/api/v1/ai/status': {},
    '/api/v1/fleet': { items: [] },
  };
}

const SHOTS = {
  // name -> { hash, clip: {x,y,width,height} } at a 1440x1010 viewport
  overview: { hash: '#page=overview', clip: { x: 0, y: 0, width: 1440, height: 1010 } },
};

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(SHOTS);
  const browser = await chromium.launch({ headless: true, executablePath: process.env.NETRA_CHROMIUM_EXECUTABLE || undefined, args: ['--no-sandbox'] });
  for (const theme of ['light', 'dark']) {
    for (const name of names) {
      const shot = SHOTS[name];
      tick = 0;
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 1010 }, deviceScaleFactor: 2, colorScheme: theme });
      await ctx.addInitScript((t) => {
        localStorage.setItem('netra-token', 'lab');
        localStorage.setItem('netra-appearance', t);
      }, theme);
      await ctx.route('**/api/**', (route) => {
        const p = new URL(route.request().url()).pathname;
        const body = fixtures()[p];
        if (body === undefined) return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
      });
      const page = await ctx.newPage();
      await page.goto(`${base}/${shot.hash}`);
      await page.waitForTimeout(SETTLE_MS);
      const file = `${out}/${name}-${theme}.png`;
      await page.screenshot({ path: file, clip: shot.clip });
      console.log('wrote', file);
      await ctx.close();
    }
  }
  await browser.close();
})();
