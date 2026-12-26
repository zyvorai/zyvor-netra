import { useCallback, useEffect, useRef, useState } from 'react';
import Nav, { Page } from './components/Nav';
import Overview from './pages/Overview';
import Connections from './pages/Connections';
import ObservedWorkloads from './pages/ObservedWorkloads';
import Explain from './pages/Explain';
import { readRoute, routeHash } from './lib/investigation';
import Path from './pages/Path';
import Drops from './pages/Drops';
import Insights from './pages/Insights';
import Topology from './pages/Topology';
import Incidents from './pages/Incidents';
import SecurityReview from './pages/SecurityReview';
import L7 from './pages/L7';
import Policies from './pages/Policies';
import Flows from './pages/Flows';
import EBPF from './pages/EBPF';
import Health from './pages/Health';
import Audit from './pages/Audit';
import Report from './pages/Report';
import Scorecard from './pages/Scorecard';
import Talkers from './pages/Talkers';
import Fleet from './pages/Fleet';
import Surfaces from './pages/Surfaces';
import Features from './pages/Features';
import Traffic from './pages/Traffic';
import Capture from './pages/Capture';
import CongestionMap from './pages/CongestionMap';
import SysctlAudit from './pages/SysctlAudit';
import NodeResources from './pages/NodeResources';
import DenyLeases from './pages/DenyLeases';
import DenyPreview from './pages/DenyPreview';
import Netlink from './pages/Netlink';
import WhatChanged from './pages/WhatChanged';
import IncidentBundle from './pages/IncidentBundle';
import NetworkRisk from './pages/NetworkRisk';
import FlowDrift from './pages/FlowDrift';
import PolicyCoverage from './pages/PolicyCoverage';
import BpfAttachments from './pages/BpfAttachments';
import Detect from './pages/Detect';
import Workloads from './pages/Workloads';
import Metrics from './pages/Metrics';
import MetricAnomalies from './pages/MetricAnomalies';
import MetricAlerts from './pages/MetricAlerts';
import InvestigateConnection from './pages/InvestigateConnection';
import FlowObservePage from './pages/FlowObservePage';
import AI from './pages/AI';
import Handoff from './pages/Handoff';
import SLO from './pages/SLO';
import DropReasons from './pages/DropReasons';
import ListenQueues from './pages/ListenQueues';
import Tuning from './pages/Tuning';
import NetDiag from './pages/NetDiag';
import IncidentTimeline from './pages/IncidentTimeline';
import ProcessIntegrity from './pages/ProcessIntegrity';
import TlsFingerprints from './pages/TlsFingerprints';
import EbpfMaps from './pages/EbpfMaps';
import PageHero from './components/PageHero';
import Login from './components/Login';
import { sessionAlive } from './api';
import { logout } from './auth';
import ToastHost from './components/ui/ToastHost';
import ConfirmHost from './components/ui/ConfirmHost';
import ErrorBoundary from './components/ui/ErrorBoundary';
import CommandPalette from './components/ui/CommandPalette';
import ShortcutSheet from './components/ui/ShortcutSheet';
import NoAgentsBanner from './components/ui/NoAgentsBanner';
import { isSearchShortcut, pageLabel } from './lib/palette';

const pageHero: Partial<Record<Page, { eyebrow: string; title: string; lede: string }>> = {
  connections: {
    eyebrow: 'Connections',
    title: 'Every observed connection.',
    lede: 'Native eBPF events, workload context, and honest explanations of observed outcomes.',
  },
  investigate: {
    eyebrow: 'Connection timeline',
    title: 'One connection, one timeline.',
    lede: 'Compose DNS, flows, netlink, policy and drops into an evidence-backed timeline. Observe-only; gaps are listed, never invented.',
  },
  'flow-observe': {
    eyebrow: 'Flows',
    title: 'History, RED and inferred paths.',
    lede: 'Flow history from Netra agents. App protocol is a port hint; process is comm/pid when TCP health matched. No payloads.',
  },
  ai: {
    eyebrow: 'Ask Netra',
    title: 'Briefs, drafts and the agent graph.',
    lede: 'Read-only natural-language triage over live aggregates. Optional LLM rewrite; never applies mode, rules or policy.',
  },
  handoff: {
    eyebrow: 'Shift handoff',
    title: 'Notes for the next on-call.',
    lede: 'On-call pack: report, playbook, coverage, fleet, audit and drop reasons. Observe-only — never extends a lease.',
  },
  slo: {
    eyebrow: 'SLO',
    title: 'Error budgets from live series.',
    lede: 'Workload SLO burn windows from observed traffic. Never applies policy or extends a lease.',
  },
  'drop-reasons': {
    eyebrow: 'Drops by reason',
    title: 'Why packets were dropped.',
    lede: 'FastPath action/reason histogram across agents. Metadata only — no payloads.',
  },
  'listen-queues': {
    eyebrow: 'Accept queues',
    title: 'TCP accept-queue depth.',
    lede: 'TCP listen depth and softirq/softnet histogram buckets from agents. Observe-only — never tunes the stack.',
  },
  'incident-timeline': {
    eyebrow: 'Incident timeline',
    title: 'What happened, in order.',
    lede: 'Audit actions and cluster-health signature transitions as a chronology. Never acks or applies.',
  },
  'what-changed': {
    eyebrow: 'What changed',
    title: 'What changed, then what broke.',
    lede: 'Audit, netlink, BPF attachment, drop, anomaly and alert signals in one order, with suspects and gaps. Read-only.',
  },
  'incident-bundle': {
    eyebrow: 'Incident Bundle',
    title: 'A shareable incident snapshot.',
    lede: 'A redacted, hash-chained bundle built from stores Netra already keeps: metrics, flows, netlink changes, metadata, BPF state, leases, audit and a what-changed timeline. Read-only.',
  },
  'network-risk': {
    eyebrow: 'Network risk',
    title: 'Floods, capacity, TLS and beacons.',
    lede: 'Inbound volumetric floods with a review-only suggested deny, conntrack and ephemeral-port exhaustion forecasts, the TLS versions clients offer, and egress that repeats at a steady interval. Read-only.',
  },
  'flow-drift': {
    eyebrow: 'Flow drift',
    title: 'What is new compared with normal.',
    lede: 'New and vanished workload dependencies and byte-rate surges against the retained flow history. A lead to review, never a verdict. Read-only.',
  },
  'policy-coverage': {
    eyebrow: 'Policy coverage',
    title: 'Where no NetworkPolicy applies.',
    lede: 'Workloads that accept any traffic because no Kubernetes NetworkPolicy restricts them, and which of those were seen talking to public addresses. Read-only.',
  },
  'process-integrity': {
    eyebrow: 'Process integrity',
    title: 'Cap, netns and exe-hash drift.',
    lede: 'Observe-only findings on datapath-tracked processes. Comm and pid only — never argv.',
  },
  'tls-fingerprints': {
    eyebrow: 'TLS fingerprints',
    title: 'JA3 risk without decrypt.',
    lede: 'Client fingerprints, rare JA3 ranking and ECH sightings from the datapath. Observe only — never decrypts or applies policy.',
  },
  'ebpf-maps': {
    eyebrow: 'eBPF Maps',
    title: 'Maps Netra has pinned.',
    lede: 'Desired map inventory under /sys/fs/bpf/netra — filled vs empty, entry samples. Never touches Cilium-owned maps.',
  },
  workloads: {
    eyebrow: 'Workloads',
    title: 'Workloads and their network evidence.',
    lede: 'Explore identities and network evidence reported by Netra agents.',
  },
  explain: {
    eyebrow: 'Explain connection',
    title: 'Explain a connection.',
    lede: 'Passive, read-only evidence from agent reports — the same diagnostics as netractl explain, one selector away.',
  },
  pods: {
    eyebrow: 'Pods',
    title: 'Pods and their network identity.',
    lede: 'Kubernetes workloads resolved from Netra’s cgroup map — identity for observe and leased enforce.',
  },
  vms: {
    eyebrow: 'VMs',
    title: 'Virtual machines and their traffic.',
    lede: 'KubeVirt and host VMM processes Netra can attribute through cgroup and process metadata.',
  },
  health: {
    eyebrow: 'Health',
    title: 'TCP and DNS from the kernel.',
    lede: 'Sockops and packet hooks measure RTT, retransmits, RTOs, resets, and cleartext DNS latency.',
  },
  path: {
    eyebrow: 'Connect latency',
    title: 'Connect latency and pressure.',
    lede: 'Measured active TCP establishment and cwnd/packets-out pressure from standalone sockops.',
  },
  drops: {
    eyebrow: 'Drops',
    title: 'Where packets disappear.',
    lede: 'Kernel skb reasons, softnet pressure, interface counters, windowed kernel-network diagnostics, and Netra policy-drop detective findings — see also Congestion Map for where in the stack.',
  },
  congestion: {
    eyebrow: 'Congestion Map',
    title: 'Where the stack is under pressure.',
    lede: 'A pictorial view of the Linux network stack — NIC, softirq, IP, sockets, qdisc, conntrack — colored by where the cluster is congested right now, cluster-wide with per-node drill-down.',
  },
  tuning: {
    eyebrow: 'Tuning advisor',
    title: 'What to tune, and why.',
    lede: 'The packet path from NIC to application, with the loss at each stage and the settings the evidence says to change. Netra never applies them.',
  },
  netdiag: {
    eyebrow: 'Network diagnostics',
    title: 'What is wrong, and what to do.',
    lede: 'Link, bond, MTU, TCP, routing, conntrack, clock, service and DNS problems, each with its evidence and a next step. Netra changes nothing.',
  },
  'sysctl-audit': {
    eyebrow: 'Sysctl Audit',
    title: 'Network hardening, checked.',
    lede: 'A flat, baseline-checked inventory of security posture, IPv6, TCP lifecycle, conntrack timeouts, and ARP/bridge sysctls — separate from Congestion Map’s evidence-correlated findings.',
  },
  'node-resources': {
    eyebrow: 'Node Resources',
    title: 'CPU, memory, and load — per node.',
    lede: 'A "top"-like snapshot of host CPU, memory, and load average, plus per-workload cgroup CPU/memory usage — complements Sysctl Audit (settings) and Congestion Map (network-stack pressure) with raw compute pressure.',
  },
  l7: {
    eyebrow: 'HTTP & SNI',
    title: 'TLS and cleartext HTTP context.',
    lede: 'Best-effort SNI and HTTP Host from the datapath — evidence for review, not a full proxy. JA3/JA4 and encrypted DNS live under Surfaces.',
  },
  'deny-preview': {
    eyebrow: 'Deny Preview',
    title: 'What a deny would match.',
    lede: 'Review-only match of a proposed emergency deny against live agent counters or retained flow history. Applies nothing.',
  },
  'deny-leases': {
    eyebrow: 'Deny Leases',
    title: 'Deny rules that expire.',
    lede: 'Read-only view of leased deny rules created by declarative denysets: expiring soon, the create/extend/expire/revoke timeline and the safety rails.',
  },
  netlink: {
    eyebrow: 'Route & link changes',
    title: 'Routes and links that changed.',
    lede: 'Read-only RTNL change recorder and findings — default-route loss, uplink down, failed neighbors. Netra never mutates the stack.',
  },
  'bpf-attachments': {
    eyebrow: 'BPF Attachments',
    title: 'Attached programs and hook drift.',
    lede: 'Inventory of BPF programs the kernel reports. Missing Netra hooks mean restart the agent; Cilium programs are listed and left alone.',
  },
  detect: {
    eyebrow: 'Detect',
    title: 'DNS and scan findings.',
    lede: 'GA observe-only detectors for DNS anomalies and scan/fan-out patterns. Correlate on Security Review; never auto-enforce from this page.',
  },
  surfaces: {
    eyebrow: 'Threat boards',
    title: 'Encrypted, threat and fleet boards.',
    lede: 'P1–P5 metadata: JA3/JA4, encrypted DNS, shadow SaaS, destination risk, exfil/lateral drafts, compliance, fleet tenants — no decrypt, no payload export.',
  },
  features: {
    eyebrow: 'Features',
    title: 'Capabilities you can turn on.',
    lede: 'Install-time and controller/agent flags — DNS detect, scan detect, auto-mitigate, AI rewrite, GitOps, TLS fingerprints. Does not flip enforce or apply denies.',
  },
  insights: {
    eyebrow: 'Insights',
    title: 'Baselines, drift and exposure.',
    lede: 'Baselines, drift, and review-only remediation proposals derived from exact eBPF counters.',
  },
  topology: {
    eyebrow: 'Topology',
    title: 'Observed traffic as a graph.',
    lede: 'The same observed-traffic dependency graph, live and force-directed — drift, rate-drift, and exposure findings overlaid as node color.',
  },
  'security-review': { eyebrow: 'Security', title: 'Review the evidence.', lede: 'Threat feed history, deny-rule suggestions and recent security signals on the same workload. Observe only.' },
  incidents: {
    eyebrow: 'Incidents',
    title: 'Related signals, grouped.',
    lede: 'Health, drift, exposure, drops, and audit events joined by shared source — surfaced only when two or more independent signals point at the same place.',
  },
  ebpf: {
    eyebrow: 'Firewall',
    title: 'Deny rules and emergency controls.',
    lede: 'Every configured rule in one place — deny lists, DDoS shield, and NetPol — plus emergency controls. Netra owns only /sys/fs/bpf/netra.',
  },
  flows: {
    eyebrow: 'Hubble stream',
    title: 'Live flows from Hubble.',
    lede: 'Live flows and verdicts from Hubble Relay. Needs Cilium with Hubble on; flow history from Netra agents is under Flows.',
  },
  policies: {
    eyebrow: 'Policies',
    title: 'Cilium network policies.',
    lede: 'Plan and apply CiliumNetworkPolicy when CRDs are present. Standalone eBPF controls work without Cilium.',
  },
  audit: {
    eyebrow: 'Audit',
    title: 'Who changed what.',
    lede: 'Controller audit trail for policy and datapath actions.',
  },
  report: {
    eyebrow: 'Briefing',
    title: 'A health and drift briefing.',
    lede: 'A point-in-time health, drift, and incident briefing plus review-only playbook steps. Nothing on this page applies policy.',
  },
  scorecard: {
    eyebrow: 'Health score',
    title: 'Health score for the shift.',
    lede: 'Health, stale agents, detached programs, and blocked events folded into a 0–100 board. Observe-only.',
  },
  talkers: {
    eyebrow: 'Top destinations',
    title: 'Where traffic is going.',
    lede: 'Top destination IPs by packet count from current agent reports. No payloads.',
  },
  fleet: {
    eyebrow: 'Fleet',
    title: 'All nodes at a glance.',
    lede: 'Compact per-node agent inventory plus the eBPF hook/program coverage matrix — attached vs detached, missing maps.',
  },
  traffic: {
    eyebrow: 'Traffic',
    title: 'What the network is carrying.',
    lede: 'Namespace, protocol, port, and DNS breakdowns from current agent destination stats. No payloads.',
  },
  capture: {
    eyebrow: 'Capture',
    title: 'Live packet capture.',
    lede: 'Filtered, time-bounded packet capture per node — full packet bytes by default. A standalone, fail-open eBPF observer; never affects the datapath verdict.',
  },
  metrics: {
    eyebrow: 'Metrics',
    title: 'Per-second metrics.',
    lede: 'Host, network, workload, application and eBPF datapath metrics, collected per second on each node and streamed live. Dashboards build themselves from what the agents report.',
  },
  'metric-anomalies': {
    eyebrow: 'Anomalies',
    title: 'What looks unusual, and what changed.',
    lede: 'Every dimension has its own unsupervised model on the node. Drag across the timeline to rank the metrics that shifted most in that window.',
  },
  'metric-alerts': {
    eyebrow: 'Metric Alerts',
    title: 'Alert rules and silences.',
    lede: 'Threshold and anomaly-rate rules with delays and hysteresis, delivered through the configured alert channels. Alerts never change the datapath.',
  },
};

export default function App() {
  // Defaults to 'overview' exactly like plain useState('overview') did when
  // there's no hash — only differs when the URL already carries a shared
  // investigation link (#page=...), so a pasted link opens directly to it.
  const [page, setPage] = useState<Page>(() => readRoute(window.location.hash).page as Page);
  const [loggedIn, setLoggedIn] = useState<boolean | null>(null);
  const [authError, setAuthError] = useState('');

  useEffect(() => {
    let cancel = false;
    sessionAlive().then((ok) => {
      if (!cancel) setLoggedIn(ok);
    });
    return () => {
      cancel = true;
    };
  }, []);

  useEffect(() => {
    const onExpired = () => {
      setAuthError('Your session expired, or the controller no longer accepts it. Sign in again; you will come back to this page.');
      setLoggedIn(false);
    };
    window.addEventListener('netra-auth-expired', onExpired);
    return () => window.removeEventListener('netra-auth-expired', onExpired);
  }, []);

  // A Nav click shows the page and keeps the hash in step with it, via
  // replaceState: no history entry and no hashchange event, so the click
  // behaves as before. The hash must name the page because the investigation
  // filters and "Copy link" derive the page from it: with an empty hash they
  // read 'overview', so typing in a filter opened from the menu jumped the
  // user back to the Overview. The filter scope in the hash is carried over.
  const goPage = useCallback((next: Page) => {
    setPage(next);
    window.history.replaceState(null, '', routeHash(next, readRoute(window.location.hash).scope));
  }, []);

  // This listener lets the investigation feature's own navigate() calls
  // (which set the hash, for shareable links) switch the visible page too.
  useEffect(() => {
    const onHashChange = () => setPage(readRoute(window.location.hash).page as Page);
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const mainRef = useRef<HTMLElement>(null);
  const firstPage = useRef(true);

  // The tab title names the page (history, bookmarks and screen readers read it), and after a
  // menu navigation focus moves to the page so keyboard users do not have to tab back through
  // the whole menu. Not on first load: that would steal focus from the address bar flow.
  useEffect(() => {
    const label = pageLabel(page);
    document.title = page === 'overview' ? 'Netra' : /netra/i.test(label) ? label : `${label} · Netra`;
    if (firstPage.current) {
      firstPage.current = false;
      return;
    }
    mainRef.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [page]);

  // "/" jumps to the page's search or filter box, like most consoles.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!isSearchShortcut(e, e.target as HTMLElement | null)) return;
      const box = document.querySelector<HTMLInputElement>('main input[type="search"], main input.input-field, main input[placeholder*="ilter" i]');
      if (!box) return;
      e.preventDefault();
      box.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  if (loggedIn === null) {
    return (
      <div className="splash" role="status">
        <img src="/netra-logomark.svg" alt="" aria-hidden width="32" height="32" />
        <p>Checking your session…</p>
      </div>
    );
  }
  if (!loggedIn) {
    return (
      <Login
        returnTo={page === 'overview' ? undefined : pageLabel(page)}
        initialError={authError}
        onLogin={() => {
          setAuthError('');
          setLoggedIn(true);
        }}
      />
    );
  }

  const body = {
    overview: <Overview onNavigate={goPage} />,
    connections: <Connections />,
    workloads: <ObservedWorkloads />,
    explain: <Explain />,
    pods: <Workloads key="pod" kind="pod" />,
    vms: <Workloads key="vm" kind="vm" />,
    investigate: <InvestigateConnection />,
    'flow-observe': <FlowObservePage />,
    health: <Health />,
    path: <Path />,
    drops: <Drops />,
    congestion: <CongestionMap />,
    'sysctl-audit': <SysctlAudit />,
    tuning: <Tuning />,
    netdiag: <NetDiag />,
    'node-resources': <NodeResources />,
    l7: <L7 />,
    'deny-preview': <DenyPreview />,
    'deny-leases': <DenyLeases />,
    netlink: <Netlink />,
    'bpf-attachments': <BpfAttachments />,
    'ebpf-maps': <EbpfMaps />,
    detect: <Detect />,
    surfaces: <Surfaces />,
    'tls-fingerprints': <TlsFingerprints />,
    features: <Features />,
    insights: <Insights />,
    topology: <Topology />,
    incidents: <Incidents />,
    'security-review': <SecurityReview />,
    policies: <Policies />,
    flows: <Flows />,
    ebpf: <EBPF />,
    audit: <Audit />,
    report: <Report />,
    scorecard: <Scorecard />,
    talkers: <Talkers />,
    fleet: <Fleet />,
    traffic: <Traffic />,
    capture: <Capture />,
    metrics: <Metrics />,
    'metric-anomalies': <MetricAnomalies />,
    'metric-alerts': <MetricAlerts />,
    ai: <AI />,
    handoff: <Handoff />,
    slo: <SLO />,
    'drop-reasons': <DropReasons />,
    'listen-queues': <ListenQueues />,
    'incident-timeline': <IncidentTimeline />,
    'what-changed': <WhatChanged />,
    'incident-bundle': <IncidentBundle />,
    'network-risk': <NetworkRisk />,
    'flow-drift': <FlowDrift />,
    'policy-coverage': <PolicyCoverage />,
    'process-integrity': <ProcessIntegrity />,
  }[page];

  const hero = pageHero[page];

  return (
    <>
      <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); mainRef.current?.focus(); }}>
        Skip to content
      </a>
      <ToastHost />
      <ConfirmHost />
      <CommandPalette onGo={goPage} />
      <ShortcutSheet onGo={goPage} />
      <Nav
        page={page}
        setPage={goPage}
        onLogout={() => {
          logout();
          setLoggedIn(false);
        }}
      />
      <main id="main" ref={mainRef} tabIndex={-1}>
        {/* Keyed on `page` so the hero and body remount (rather than just
            re-render in place) on every navigation, re-triggering their
            fadeRise entrance animations — otherwise PageHero, being
            the same component type at the same tree position across page
            switches, would just update props with no visible transition. */}
        <div key={page} className="route-enter">
          <NoAgentsBanner page={page} onGo={goPage} />
          {hero && <PageHero eyebrow={hero.eyebrow} title={hero.title} lede={hero.lede} />}
          <ErrorBoundary pageLabel={pageLabel(page)}>{body}</ErrorBoundary>
        </div>
      </main>
    </>
  );
}
