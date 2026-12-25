import {useState} from 'react';
import type {ReactNode} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import ThemedImage from '@theme/ThemedImage';
import Reveal from '@site/src/components/Reveal';
import facts from '@site/src/data/facts.generated.json';
import {Section} from '@site/src/components/marketing/Shell';
import s from './Home.module.css';

export const F = facts;

/* ------------------------------------------------------------- shared */

function Code({children}: {children: string}): ReactNode {
  const [done, setDone] = useState(false);
  const copy = () => {
    try {
      void navigator.clipboard.writeText(children).then(() => {
        setDone(true);
        window.setTimeout(() => setDone(false), 1500);
      });
    } catch {
      /* clipboard unavailable: leave the text selectable */
    }
  };
  return (
    <pre className={s.code}>
      {children}
      <button type="button" className={s.copy} onClick={copy} aria-label="Copy to clipboard">
        {done ? 'Copied' : 'Copy'}
      </button>
    </pre>
  );
}

function Tabs<T extends {id: string; label: string}>({
  items,
  value,
  onChange,
  label,
}: {
  items: readonly T[];
  value: string;
  onChange: (id: string) => void;
  label: string;
}): ReactNode {
  return (
    <div className={s.tabs} role="tablist" aria-label={label}>
      {items.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={t.id === value}
          className={clsx(s.tab, t.id === value && s.tabOn)}
          onClick={() => onChange(t.id)}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- why */

export function Why(): ReactNode {
  const cards: [string, string][] = [
    [
      'Standalone',
      'The node agent owns its own eBPF programs and maps under /sys/fs/bpf/netra. No CNI dependency; Cilium and Hubble add context when they are present.',
    ],
    [
      'Observe first',
      'Drops, TCP paths, DNS, L7 metadata, per-second metrics and anomalies, read from the kernel without touching the data path.',
    ],
    [
      'Leased enforcement',
      'Deny rules preview first, then sit behind a time-limited lease that fails open on expiry, restart or failover.',
    ],
  ];
  return (
    <Section
      id="why"
      eyebrow="Why Netra"
      title="Built for the incident, not the dashboard wall."
      lede="Most network tools couple to one CNI or sit permanently in the data path. Netra is an emergency layer you reach for: it shows what the kernel sees, and lets you contain a problem without betting the cluster on it.">
      <div className={s.why}>
        {cards.map(([t, p], i) => (
          <Reveal key={t} delay={i * 80}>
            <div className={s.whyCard}>
              <h3>{t}</h3>
              <p>{p}</p>
            </div>
          </Reveal>
        ))}
      </div>
    </Section>
  );
}

/* -------------------------------------------------------- stack scene */

export function StackScene(): ReactNode {
  const Box = ({x, y, w, h, t, sub, accent}: {x: number; y: number; w: number; h: number; t: string; sub: string; accent?: boolean}) => (
    <g>
      <rect x={x} y={y} width={w} height={h} rx="14" className={accent ? s.sceneBoxAccent : s.sceneBox} />
      <text x={x + 16} y={y + 28} className={s.sceneTitle}>{t}</text>
      <text x={x + 16} y={y + 50} className={s.sceneSub}>{sub}</text>
    </g>
  );
  const outs: [string, string][] = [
    ['Dashboard', 'web UI on :30870'],
    ['netractl', 'CLI for every API'],
    [`MCP, ${F.mcpTools} tools`, `${F.mcpReadTools} read-only by default`],
    ['Loki, OTLP, SIEM', 'push exporters'],
  ];
  return (
    <Section
      id="how"
      tint
      eyebrow="How it works"
      title="Kernel to controller to you."
      lede="One privileged agent per node loads the programs and reports to a single controller. Everything you see in the dashboard, CLI, MCP or an exporter comes from that one path.">
      <Reveal>
        <div className={s.scene}>
          <svg viewBox="0 0 920 330" role="img" aria-label="Kernel hooks feed the node agent, which reports to the netrad controller, which serves the dashboard, netractl, MCP and exporters">
            <Box x={10} y={120} w={200} h={70} t="Linux kernel" sub="cgroup, sockops, TCX, XDP" />
            <Box x={270} y={120} w={210} h={70} t="Node agent" sub="DaemonSet, owns /sys/fs/bpf/netra" accent />
            <Box x={540} y={120} w={150} h={70} t="netrad" sub="API, leases, store" accent />
            {outs.map(([t, sub], i) => (
              <Box key={t} x={740} y={10 + i * 80} w={170} h={64} t={t} sub={sub} />
            ))}
            <path d="M210 155 H270" className={s.sceneLink} />
            <path d="M480 155 H540" className={s.sceneLink} />
            {outs.map(([t], i) => (
              <path key={t} d={`M690 155 C 715 155, 715 ${42 + i * 80}, 740 ${42 + i * 80}`} className={s.sceneLink} />
            ))}
          </svg>
          <p className={s.sceneNote}>
            Enforcement is a lease. If the controller, agent or HA leader goes away, rules expire back to observe.
          </p>
        </div>
      </Reveal>
    </Section>
  );
}

/* --------------------------------------------------------- walkthrough */

// Console captures under docs/ux/console/, each in a light and a dark variant (the Docusaurus static
// directory is docs/ux, so they are served from /console/). Synthetic lab data.
const SHOTS = [
  {id: 'overview', label: 'Overview', name: 'overview', q: 'What is the cluster doing right now?', body: 'The live datapath, packet and DNS rates, and which agents are reporting.', to: '/docs/getting-started/quickstart', cta: 'Quickstart'},
  {id: 'drops', label: 'Drops', name: 'drops', q: 'Why are packets being dropped?', body: 'Kernel drop reasons, softnet pressure and policy-aware findings in one place.', to: '/docs/diagnose/drop-diagnostics', cta: 'Drop diagnostics'},
  {id: 'congestion', label: 'Congestion', name: 'congestion', q: 'Where in the stack is it slow?', body: 'Per-node kernel findings from the NIC to the socket, each with its evidence and a next step.', to: '/docs/getting-started/features', cta: 'Feature map'},
  {id: 'capture', label: 'Capture', name: 'capture', q: 'What is actually on the wire?', body: 'Filtered, time-bounded packet capture per node, streamed live.', to: '/docs/diagnose/capture', cta: 'Packet capture'},
  {id: 'preview', label: 'Policy preview', name: 'preview', q: 'What would this policy break?', body: 'A preflight plan and a simulation against observed traffic, before anything is applied.', to: '/docs/contain/deny-preview', cta: 'Deny preview'},
] as const;

function Shot({name, alt}: {name: string; alt: string}): ReactNode {
  const sources = {
    light: useBaseUrl(`/console/${name}-light.webp`),
    dark: useBaseUrl(`/console/${name}-dark.webp`),
  };
  return <ThemedImage className={s.shot} sources={sources} alt={alt} loading="lazy" />;
}

export function Walkthrough(): ReactNode {
  const [id, setId] = useState<string>(SHOTS[0].id);
  const cur = SHOTS.find((x) => x.id === id) ?? SHOTS[0];
  return (
    <Section
      id="product"
      eyebrow="The product"
      title="A real dashboard, captured live."
      lede="The console, in light and dark, on a synthetic lab dataset.">
      <Reveal>
        <Tabs items={SHOTS} value={id} onChange={setId} label="Dashboard pages" />
        <div className={s.panel}>
          <Shot name={cur.name} alt={`Netra ${cur.label} page`} />
          <div className={s.panelText}>
            <h3>{cur.label}</h3>
            <p className={s.q}>{cur.q}</p>
            <p>{cur.body}</p>
            <Link to={cur.to}>{cur.cta} →</Link>
            <p style={{marginTop: '1rem'}}>
              <Link to="/gallery">See the full tour →</Link>
            </p>
          </div>
        </div>
      </Reveal>
    </Section>
  );
}

/* ------------------------------------------------------------ explorer */

const CAPS = [
  {id: 'diagnose', label: 'Diagnose', q: 'Why was this connection dropped?', body: 'Kernel drop attribution shows which connections the kernel drops, why, and by which function, with the context captured around the drop.', cmd: 'netractl ebpf drops', to: '/docs/diagnose/drop-diagnostics', cta: 'Drop diagnostics'},
  {id: 'investigate', label: 'Investigate', q: 'What happened to this failed connect?', body: 'Failed-connection timeline with flow history, RED, traces and stacks — observe-only, never applies a deny.', cmd: 'netractl investigate connection --peer 203.0.113.10 --port 443', to: '/docs/operate/flow-log', cta: 'Flow log'},
  {id: 'surfaces', label: 'Surfaces', q: 'What encrypted and threat surfaces exist?', body: 'One board for TLS/JA3 risk, encrypted DNS, ECH-blind, shadow SaaS, destination risk, DNS intel and more — catalogued as P0–P5 observe surfaces.', cmd: 'netractl handoff --format markdown', to: '/docs/getting-started/features', cta: 'Feature map'},
  {id: 'listen', label: 'Listen pressure', q: 'Which accept queues are about to refuse?', body: 'TCP listen-queue depth and softirq/softnet histogram buckets from each agent — observe-only, never tunes somaxconn.', cmd: 'netractl ebpf listen-queues', to: '/docs/diagnose/drop-diagnostics', cta: 'Drop diagnostics'},
  {id: 'capture', label: 'Capture', q: 'What is actually on the wire?', body: 'Start a filtered, time-bounded packet capture on one node and stream it live to the dashboard, netractl or MCP.', cmd: 'netractl capture start node-1 --backend afpacket --protocol tcp --host 10.0.0.5', to: '/docs/diagnose/capture', cta: 'Packet capture'},
  {id: 'contain', label: 'Contain', q: 'Can I stop it without risking an outage?', body: 'Preview a deny rule against live traffic first. Applied rules sit behind a lease that fails open to observe.', cmd: 'netractl ebpf deny-preview cidr 203.0.113.0/24 egress', to: '/docs/contain/deny-preview', cta: 'Deny preview'},
  {id: 'measure', label: 'Measure', q: 'What changed in the last hour?', body: 'Per-second host, network and workload metrics, scored for anomalies, SLO burn windows and alert rules — reading never acks or silences.', cmd: 'netractl metrics anomalies --after -3600', to: '/docs/operate/metrics', cta: 'Metrics platform'},
  {id: 'automate', label: 'Automate', q: 'Can my agent do this?', body: `netra-mcp exposes ${F.mcpTools} tools over stdio. ${F.mcpReadTools} are read-only; the rest need NETRA_MCP_ALLOW_MUTATIONS=true.`, cmd: `docker run -i --rm -e NETRA_URL -e NETRA_API_KEY ${F.mcpImage}`, to: '/docs/integrations/mcp-integration', cta: 'MCP integration'},
] as const;

export function Explorer(): ReactNode {
  const [id, setId] = useState<string>(CAPS[0].id);
  const cur = CAPS.find((x) => x.id === id) ?? CAPS[0];
  return (
    <Section
      id="capabilities"
      tint
      eyebrow="Capabilities"
      title="Pick the question you have."
      lede="Each answer is a command you can run today, backed by a page of docs.">
      <Reveal>
        <Tabs items={CAPS} value={id} onChange={setId} label="Capabilities" />
        <div className={clsx(s.panel, s.panelWide)}>
          <div className={s.panelText}>
            <h3>{cur.q}</h3>
            <p>{cur.body}</p>
            <Link to={cur.to}>{cur.cta} →</Link>
          </div>
          <Code>{cur.cmd}</Code>
        </div>
      </Reveal>
    </Section>
  );
}

/* ----------------------------------------------------------- agents/MCP */

export function Agents(): ReactNode {
  const cfg = `{
  "mcpServers": {
    "netra": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
               "-e", "NETRA_URL", "-e", "NETRA_API_KEY",
               "${F.mcpImage}"],
      "env": { "NETRA_URL": "https://netra.example:30870", "NETRA_API_KEY": "..." }
    }
  }
}`;
  return (
    <Section
      id="agents"
      eyebrow="For AI agents"
      title="Network intelligence your agent can use."
      lede={`Netra is listed in the official MCP Registry as ${F.mcpName}. The server is stdlib-only Go, with no MCP SDK.`}>
      <Reveal>
        <div className={s.numbers}>
          <div><b>{F.mcpTools}</b><span>tools</span></div>
          <div><b>{F.mcpReadTools}</b><span>read-only by default</span></div>
          <div><b>{F.mcpPrompts}</b><span>prompts</span></div>
          <div><b>{F.mcpResources}</b><span>resources</span></div>
        </div>
        <div className={s.agents}>
          <div className={s.panelText}>
            <p>
              Ask for the drop context of a pod, the anomalous metrics of the last hour or a security review, and get structured answers from the live controller.
            </p>
            <div className={s.gate}>
              <b>Mutations are opt-in.</b> {F.mcpMutatingTools} mutating tools stay hidden unless
              {' '}<code>NETRA_MCP_ALLOW_MUTATIONS=true</code>. Policy apply still needs a plan token and risk confirmation, and enforcement stays leased.
            </div>
            <p style={{marginTop: '1rem'}}>
              <Link to="/docs/reference/mcp-tools">Browse the tool catalog →</Link>
              {'  '}
              <Link to="/docs/integrations/mcp-integration">Setup →</Link>
            </p>
          </div>
          <Code>{cfg}</Code>
        </div>
      </Reveal>
    </Section>
  );
}

/* ------------------------------------------------------------ receipts */

export function Receipts(): ReactNode {
  const items: [string, string][] = [
    ['Tested on every push', 'Go build, vet and test, web typecheck and tests, Helm lint and render, a clang BPF compile and PROG_TEST_RUN, and live veth smokes for capture, flows, metrics, netlink and TLS fingerprints.'],
    ['Read-only where it matters', 'No payload, argv or Secret collection. Netra never modifies or pins over Cilium-owned maps, and the security review only suggests.'],
    ['Signed and listed', 'Release images are cosign-signed with an SBOM, and the MCP server is in the official MCP Registry.'],
  ];
  return (
    <Section
      id="receipts"
      eyebrow="Receipts"
      title="Boring in the right places."
      lede="The guarantees are written down, tested and enforced in CI, not just promised.">
      <div className={s.cards3}>
        {items.map(([t, p], i) => (
          <Reveal key={t} delay={i * 80}>
            <div className={s.receipt}>
              <h3>{t}</h3>
              <p>{p}</p>
            </div>
          </Reveal>
        ))}
      </div>
      <div className={s.badges}>
        <img src="https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml/badge.svg" alt="CI status" />
        <img src="https://img.shields.io/badge/License-Zyvor%20Production%20v2.0-blue.svg" alt="Zyvor Production Licence v2.0" />
        <Link to="/docs/security">Read the security model →</Link>
      </div>
    </Section>
  );
}

/* ------------------------------------------------------------ timeline */

const SHIPPED = [
  {v: '0.35.0', d: '2026-12-25', t: 'Leased denies from Kubernetes, flow export and service RED', p: 'LeasedDeny custom resources, OTLP and ClickHouse flow export, per-service rate, errors and latency, Tetragon ingestion, and a fix for inflated flow counts.'},
  {v: '0.34.0', d: '2026-12-16', t: 'Redesigned console and a hardened datapath', p: 'Light, Dark or System appearance, readable load errors and phone fixes in the console; a review round over every eBPF program (rate limits, TLS hello sizes, IPv6, fragments, netlink bounds, capture of ARP and VLAN frames); safer capture files, ring-buffer retries and same-origin redirects.'},
  {v: '0.33.0', d: '2026-11-25', t: 'Incident bundles, flow drift, beacons and policy coverage', p: 'Incident flight recorder with seal and report, leased denyset files and safety rails, flood and capacity views, dependency drift, periodic egress and NetworkPolicy coverage — read-only unless you lease a deny.'},
  {v: '0.32.0', d: '2026-10-19', t: 'Per-node mTLS, scoped auth, SQLite flows, investigate', p: 'Optional node-bound agent mTLS and serial deny-list; namespace/cluster/tenant scopes and service credentials; SQLite flow history with fleet fan-out; failed-connection investigate timeline.'},
  {v: '0.31.0', d: '2026-10-17', t: 'Diagnose surfaces and leased exe-hash deny', p: 'Deny Preview, Netlink, BPF Attachments and Detect boards; auto-mitigate shadow preview; detector HA warm-start; stack histograms; Helm agent.server and Envoy Gateway.'},
  {v: '0.30.1', d: '2026-10-15', t: 'Listed in the MCP Registry', p: 'netra-mcp ships as an OCI image and as io.github.zyvorai/netra.'},
];

export function Shipped(): ReactNode {
  return (
    <Section
      id="shipped"
      tint
      eyebrow="Shipped"
      title="What landed recently."
      lede="The full history is in the changelog.">
      <Reveal>
        <ul className={s.timeline}>
          {SHIPPED.map((r) => (
            <li key={r.v}>
              <span>{r.v} · {r.d}</span>
              <b>{r.t}</b>
              <p>{r.p}</p>
            </li>
          ))}
        </ul>
        <p><Link to="/docs/reference/changelog">Open the changelog →</Link></p>
      </Reveal>
    </Section>
  );
}

/* ----------------------------------------------------------- quickstart */

export function Quickstart(): ReactNode {
  return (
    <Section
      id="quickstart"
      eyebrow="Quickstart"
      title="Copy, paste, run."
      lede="Needs Linux with cgroup v2 and bpffs. The practical baseline is kernel 5.8, and TCX needs 6.6.">
      <Reveal>
        <div className={s.agents}>
          <Code>{`make install
netractl install --namespace netra-system
netractl status --wait`}</Code>
          <div className={s.panelText}>
            <p>
              The dashboard comes up on <code>https://&lt;node-ip&gt;:30870</code>. The chart pins image tags to the checkout, so clone a release tag rather than <code>main</code>.
            </p>
            <Link to="/docs/getting-started/quickstart">Full quickstart →</Link>
            {'  '}
            <Link to="/docs/getting-started/install">Install options →</Link>
          </div>
        </div>
      </Reveal>
    </Section>
  );
}
