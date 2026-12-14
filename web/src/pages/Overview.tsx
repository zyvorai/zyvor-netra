import type { ReactNode } from 'react';
import { groupDigits } from '../lib/groupDigits';
import AskNetra from '../components/AskNetra';
import DatapathHero from '../components/DatapathHero';
import KernelStackStrip, { flattenKernelFindings } from '../components/KernelStackStrip';
import Reveal from '../components/Reveal';
import type { Page } from '../components/Nav';
import { useCountUp } from '../hooks/useCountUp';
import { PulseFigure } from '../components/kit/PagePulse';
import RankedList from '../components/kit/RankedList';
import { ToneDot, type Tone } from '../components/kit/tone';
import { bytesRate, compact } from '../components/kit/format';
import { PULSE_INTERVAL_MS, useOverviewPulse } from '../hooks/useOverviewPulse';
import { ctaLabel, rankOverviewActions } from '../lib/overviewActions';
import { figureText, ringArc, scoreTone, topDropReasons } from '../lib/figures';
import '../styles/overview.css';
import { liveStatusText } from '../lib/trend';
import ErrorNote from '../components/ui/ErrorNote';

type Navigate = (page: Page) => void;

function Metric({ value, label }: { value: number | string; label: string }) {
  const numeric = typeof value === 'number' && Number.isFinite(value);
  const animated = useCountUp(numeric ? (value as number) : 0);
  return (
    <div title={numeric ? figureText(value as number).full : undefined}>
      <b>{numeric ? figureText(animated).text : value}</b>
      <span>{label}</span>
    </div>
  );
}

export { bytesRate, compact };

function StatusPill({ agents, stale, leaseUntil, pending }: { agents: number; stale: number; leaseUntil?: string; pending?: string }) {
  if (pending) {
    return (
      <span className="overview-status tone-idle" role="status">
        <i aria-hidden="true" /> {pending}
      </span>
    );
  }
  if (leaseUntil) {
    return (
      <span className="overview-status tone-lease" role="status">
        <i aria-hidden="true" /> Enforcing under lease until {new Date(leaseUntil).toLocaleTimeString()}
      </span>
    );
  }
  if (!agents) {
    return (
      <span className="overview-status tone-idle" role="status">
        <i aria-hidden="true" /> Waiting for node agents
      </span>
    );
  }
  const tone = stale > 0 ? 'warn' : 'ok';
  return (
    <span className={`overview-status tone-${tone}`} role="status">
      <i aria-hidden="true" /> Observing · {agents} agent{agents === 1 ? '' : 's'}
      {stale > 0 ? ` · ${stale} stale` : ''}
    </span>
  );
}

// ScoreRing draws the 0-100 health score as a ring, coloured by the same tone
// scale as the rest of the page. The number is also written out beside it, so
// the ring is a second reading of it, not the only one.
function ScoreRing({ score }: { score: number | null | undefined }) {
  const r = 42;
  const tone = scoreTone(score);
  const { dash, pct } = ringArc(score ?? 0, r);
  return (
    <div className={`score-ring tone-${tone}`} role="img" aria-label={score == null ? 'Health score not available yet' : `Health score ${Math.round(pct)} out of 100`}>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        <circle className="score-ring__track" cx="50" cy="50" r={r} />
        <circle className="score-ring__fill" cx="50" cy="50" r={r} strokeDasharray={dash} transform="rotate(-90 50 50)" />
      </svg>
      <span><b>{score == null ? '—' : Math.round(pct)}</b>/100</span>
    </div>
  );
}

// DropReasons ranks the kernel's own reasons for dropping packets, summed over
// nodes. Each bar is a share of ALL drops and the exact count is written next
// to it, so the bars are a picture of the list, not a replacement for it.
function DropReasons({ nodes }: { nodes: any[] | undefined }) {
  const { rows, total } = topDropReasons(nodes, 5);
  if (!rows.length) return null;
  return (
    <figure className="drop-reasons">
      <figcaption>Top drop reasons · {figureText(total).text} in all</figcaption>
      <ol>
        {rows.map((r) => (
          <li key={r.name} title={`${r.name}: ${figureText(r.count).full} (${(r.share * 100).toFixed(1)}%)`}>
            <span className="drop-reasons__name">{r.name}</span>
            <span className="drop-reasons__bar" aria-hidden="true">
              <i style={{ width: `${Math.max(2, r.share * 100).toFixed(1)}%` }} />
            </span>
            <b>{figureText(r.count).text}</b>
          </li>
        ))}
      </ol>
    </figure>
  );
}

function Chapter({
  eyebrow,
  title,
  tone,
  children,
  figures,
  extra,
  link,
  onOpen,
  flip,
}: {
  eyebrow: string;
  title: string;
  tone: Tone;
  children: ReactNode;
  figures: ReactNode;
  /** Drawn under the figures, in the same column. */
  extra?: ReactNode;
  link: string;
  onOpen?: () => void;
  flip?: boolean;
}) {
  return (
    <Reveal>
      <section className={`overview-chapter${flip ? ' overview-chapter--flip' : ''}`}>
        <div className="overview-chapter__copy">
          <p className="apple-eyebrow">
            <ToneDot tone={tone} />
            {eyebrow}
          </p>
          <h2>{title}</h2>
          {children}
          {onOpen && (
            <button type="button" className="overview-link" onClick={onOpen}>
              {link} ›
            </button>
          )}
        </div>
        {extra ? (
          <div className="overview-chapter__side">
            <div className="metrics overview-chapter__figures">{figures}</div>
            {extra}
          </div>
        ) : (
          <div className="metrics overview-chapter__figures">{figures}</div>
        )}
      </section>
    </Reveal>
  );
}

function Signals({ items }: { items: any[] }) {
  if (!items.length) return null;
  return (
    <ul className="overview-signals">
      {items.slice(0, 3).map((a: any, i: number) => (
        <li key={(a.kind || '') + (a.subject || '') + i}>
          <span className={`severity-badge ${a.severity || 'info'}`}>{a.severity || 'info'}</span> {a.message ? groupDigits(a.message) : a.kind}
        </li>
      ))}
    </ul>
  );
}

export default function Overview({ onNavigate }: { onNavigate?: Navigate }) {
  const {
    status: data,
    obs,
    health,
    l7,
    insights,
    path,
    drops,
    features: featSummary,
    dnsFindings,
    scanFindings,
    tlsfp,
    incidents,
    metricAlerts,
    metricAnomalies,
    kernelNetwork,
    digest,
    err,
    updatedAt,
    rates,
    history,
  } = useOverviewPulse();
  const go = (p: Page) => (onNavigate ? () => onNavigate(p) : undefined);

  const fp = data?.fastPath;
  const hs = health?.summary || {};
  const ls = l7?.summary || {};
  const ps = path?.summary || {};
  const ds = drops?.summary || {};
  const ins = insights || {};
  const agents = data?.agents ?? 0;
  // Zeros before an agent has ever reported are absence of data, not "all clear".
  const noAgents = data !== undefined && agents === 0;
  const stale = data?.staleAgents ?? 0;
  // Without a status answer nothing is known: neither "waiting for agents" nor "all clear".
  const pending = data !== undefined ? undefined : updatedAt ? 'Status unavailable' : 'Loading status…';
  const healthAnoms = hs.anomalies || [];
  const pathAnoms = ps.anomalies || [];
  const dropAnoms = ds.anomalies || [];
  const score = typeof hs.healthScore === 'number' ? hs.healthScore : undefined;

  const healthTone: Tone = score === undefined || noAgents ? 'idle' : healthAnoms.length || score < 80 ? 'warn' : 'ok';
  const healthTitle =
    noAgents
      ? 'No agent is reporting, so there are no TCP or DNS samples yet.'
      : score === undefined
      ? 'Waiting for TCP and DNS samples.'
      : healthAnoms.length
        ? `${healthAnoms.length} health signal${healthAnoms.length === 1 ? '' : 's'} need a look.`
        : `Health ${score}/100. Nothing out of line.`;

  const congested = ps.congestedFlows ?? 0;
  const lossy = (ps.lostOut ?? 0) + (ps.retransOut ?? 0);
  const pathTone: Tone = !path ? 'idle' : congested || pathAnoms.length ? 'warn' : 'ok';
  const pathTitle = congested
    ? `${congested.toLocaleString()} flow${congested === 1 ? '' : 's'} under congestion pressure.`
    : pathAnoms.length
      ? `${pathAnoms.length} path signal${pathAnoms.length === 1 ? '' : 's'} raised.`
      : 'Connects are clean.';

  const kernelDrops = ds.kernelDropEvents ?? 0;
  const dropTone: Tone = !drops ? 'idle' : kernelDrops || dropAnoms.length ? 'warn' : 'ok';
  const dropTitle = kernelDrops ? `${kernelDrops.toLocaleString()} kernel drops recorded.` : 'No packets going missing.';

  const drift = (ins.driftFindings ?? 0) + (ins.rateDriftFindings ?? 0);
  const behaviorTone: Tone = !insights ? 'idle' : drift || ins.highExposure ? 'warn' : 'ok';
  const behaviorTitle = drift
    ? `${drift.toLocaleString()} behavior change${drift === 1 ? '' : 's'} to review.`
    : ins.highExposure
      ? `${ins.highExposure} workload${ins.highExposure === 1 ? '' : 's'} highly exposed.`
      : 'Behavior matches what Netra learned.';

  const tls = ls.tlsHandshakes ?? 0;
  const http = ls.httpRequests ?? 0;
  const l7Tone: Tone = !l7 ? 'idle' : (ls.connectBlocked ?? 0) > 0 ? 'warn' : 'ok';
  const l7Title = tls || http ? `${compact(tls + http)} named connections.` : 'TLS and HTTP, named — no payloads.';

  const dnsList = Array.isArray(dnsFindings?.findings) ? dnsFindings!.findings! : [];
  const scanList = Array.isArray(scanFindings?.findings) ? scanFindings!.findings! : [];
  const dnsCount = dnsList.length;
  const scanCount = scanList.length;
  const ja3Raw = tlsfp?.stats?.uniqueJa3;
  const ja3 =
    typeof ja3Raw === 'number' ? ja3Raw : Array.isArray(tlsfp?.fingerprints) ? tlsfp!.fingerprints!.length : 0;
  const detectTone: Tone =
    dnsFindings == null && scanFindings == null && tlsfp == null ? 'idle' : dnsCount || scanCount ? 'warn' : 'ok';
  const detectTitle =
    dnsCount || scanCount
      ? `${dnsCount + scanCount} detect finding${dnsCount + scanCount === 1 ? '' : 's'} to review.`
      : 'DNS and scan detect quiet; TLS fingerprints sampling.';

  const kernelFindings = flattenKernelFindings(kernelNetwork?.nodes);
  const { items: actionItems, worst } = rankOverviewActions({
    kernelFindings,
    alerts: metricAlerts?.active,
    incidents: incidents?.items,
    healthAnoms,
    pathAnoms,
    dropAnoms,
    dnsFindings: dnsList,
    scanFindings: scanList,
    limit: 8,
  });
  const actionTone: Tone = !worst ? (noAgents || pending ? 'idle' : 'ok') : worst.tone;
  const actionEyebrow = actionItems.length ? 'Needs action' : pending ? pending : noAgents ? 'No data yet' : 'All clear';
  const actionTitle = worst
    ? digest?.headline || worst.title
    : pending
      ? 'Nothing can be judged until the controller answers.'
    : noAgents
      ? 'Nothing can be judged until a node agent reports.'
      : digest?.headline || 'Nothing needs you right now.';
  const datapathPressure: Tone =
    actionTone === 'bad' || dropTone === 'warn' || (rates?.blocked ?? 0) > 0 ? (actionTone === 'bad' ? 'bad' : 'warn') : agents ? 'ok' : 'idle';

  const liveState: 'live' | 'stale' | 'idle' = err ? 'stale' : updatedAt ? 'live' : 'idle';
  const series = (k: 'packets' | 'bytes' | 'dns' | 'blocked') => history.map((h) => h[k]);

  return (
    <div className="overview">
      <header className="hero">
        <p className="eyebrow">STANDALONE eBPF DATAPATH</p>
        <h1>See the network. Diagnose it. Contain it.</h1>
        <p>
          Netra runs its own eBPF datapath for workload flows, TCP health, DNS timing, socket identity, and leased emergency
          controls.
        </p>
        <p className={`ov-verdict tone-${actionTone}`} aria-label="Current verdict">
          <ToneDot tone={actionTone} />
          <span>{actionTitle}</span>
        </p>
        <div className="overview-hero-row">
          <StatusPill agents={agents} stale={stale} leaseUntil={fp?.enforceUntil} pending={pending} />
          {onNavigate && (
            <button type="button" className="overview-link" onClick={go('ebpf')}>
              Open Firewall ›
            </button>
          )}
        </div>
      </header>

      {fp?.enforceUntil && <p className="warning">Enforcement lease expires {new Date(fp.enforceUntil).toLocaleString()}.</p>}
      {stale > 0 && (
        <p className="warning">
          One or more agents are stale. Each node independently fails back to observe mode after its controller timeout.
        </p>
      )}

      <section className="overview-stage" aria-labelledby="overview-stage-title">
        <div className="overview-stage__head">
          <h2 id="overview-stage-title">The datapath, live.</h2>
          <span className={`overview-live ov-live ov-live--${liveState}`}>
            <i aria-hidden="true" /> <span aria-hidden="true">refreshes every {PULSE_INTERVAL_MS / 1000}s</span>
            <span className="ov-sr" role="status" aria-live="polite">
              {liveStatusText(liveState, PULSE_INTERVAL_MS / 1000)}
            </span>
          </span>
        </div>
        <DatapathHero
          workloads={obs?.topWorkloads || []}
          hooks={obs?.hooks || {}}
          agents={agents}
          packetsPerSecond={rates?.packets}
          blockedPerSecond={rates?.blocked}
          detectActive={dnsCount + scanCount > 0}
          pressure={datapathPressure}
        />
        <div className="overview-pulse">
          <PulseFigure label="packets / s" trend value={rates?.packets} format={compact} series={series('packets')} />
          <PulseFigure label="throughput" trend value={rates?.bytes} format={bytesRate} series={series('bytes')} />
          <PulseFigure label="DNS queries / s" trend value={rates?.dns} format={compact} series={series('dns')} />
          <PulseFigure
            label="blocked / s" trend
            value={rates?.blocked}
            format={compact}
            series={series('blocked')}
            tone={(rates?.blocked ?? 0) > 0 ? 'warn' : undefined}
          />
        </div>
        <div className="metrics overview-totals">
          <Metric value={agents} label="node agents" />
          <Metric value={obs?.packets ?? 0} label="packets counted" />
          <Metric value={obs?.blocked ?? 0} label="blocked packets" />
          <Metric value={obs?.dnsQueries ?? 0} label="DNS events" />
          <Metric value={featSummary?.on ?? '—'} label="features on" />
        </div>
      </section>

      <Reveal>
        <section className="overview-action" aria-labelledby="overview-action-title">
          <div className="overview-action__copy">
            <p className="apple-eyebrow">
              <ToneDot tone={actionTone} />
              {actionEyebrow}
            </p>
            <h2 id="overview-action-title">{actionTitle}</h2>
            {actionItems.length === 0 && noAgents ? (
              <p>Counters read zero because no node agent is reporting, not because the network is quiet. Deploy the agent and watch it appear under Fleet.</p>
            ) : actionItems.length === 0 ? (
              <p>Incidents, metric alerts, congestion and detectors are quiet. Keep watching the live datapath above.</p>
            ) : (
              <p>
                Ranked from congestion and raised alerts through incidents, anomalies and detect findings. Read-only —
                open the page to investigate.
              </p>
            )}
            <div className="overview-action__cta">
              {onNavigate && (
                <button type="button" className="primary" onClick={go(worst?.page || 'connections')}>
                  {ctaLabel(worst?.page)}
                </button>
              )}
              {digest?.headline && worst && <p className="overview-action__digest">{digest.headline}</p>}
            </div>
            {actionItems.length > 0 && (
              <ul className="overview-action__list">
                {actionItems.map((a) => (
                  <li key={a.id}>
                    <span className={`severity-badge ${a.severity}`}>{a.severity}</span>
                    <div>
                      <b>{a.title}</b>
                      <small>{a.detail}</small>
                    </div>
                    {onNavigate && (
                      <button type="button" className="overview-link" onClick={go(a.page)}>
                        Open ›
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <KernelStackStrip nodes={kernelNetwork?.nodes} onOpen={go('congestion')} />
        </section>
      </Reveal>

      <Chapter eyebrow="Network health" title={healthTitle} tone={healthTone} link="Open Network Health" onOpen={go('health')}
        figures={
          <>
            <ScoreRing score={typeof score === 'number' ? score : null} />
            <Metric value={hs.tcpConnections ?? 0} label="TCP connections" />
            <Metric value={hs.estimatedConnectFailures ?? 0} label="est. TCP failures" />
            <Metric value={hs.dnsFailures ?? 0} label="DNS failures" />
          </>
        }
      >
        <p>Sockops and packet hooks time every TCP connect and cleartext DNS answer, straight from the kernel.</p>
        <Signals items={healthAnoms} />
      </Chapter>

      <Chapter eyebrow="HTTP & SNI" title={l7Title} tone={l7Tone} link="Open HTTP & SNI" onOpen={go('l7')} flip
        figures={
          <>
            <Metric value={tls} label="TLS SNI" />
            <Metric value={http} label="HTTP/1 requests" />
            <Metric value={ls.connectAttempts ?? 0} label="socket attempts" />
            <Metric value={ls.connectBlocked ?? 0} label="blocked attempts" />
          </>
        }
      >
        <p>Best-effort SNI and HTTP Host from the datapath. Evidence for review, never a proxy.</p>
      </Chapter>

      <Chapter
        eyebrow="Detect (GA)"
        title={detectTitle}
        tone={detectTone}
        link="Open Detect"
        onOpen={go('detect')}
        figures={
          <>
            <Metric value={dnsFindings == null ? '—' : dnsCount} label="DNS findings" />
            <Metric value={scanFindings == null ? '—' : scanCount} label="scan findings" />
            <Metric value={tlsfp == null ? '—' : ja3} label="unique JA3" />
            <Metric value={featSummary?.on ?? '—'} label="features on" />
          </>
        }
      >
        <p>
          Observe-only DNS and scan detectors run by default. JA3/JA4 fingerprints live under Threat boards and HTTP & SNI — no decrypt,
          no payloads.
        </p>
        <Signals
          items={[...dnsList, ...scanList].slice(0, 2).map((f: any) => ({
            severity: 'warning',
            kind: f.kind || 'detect',
            message: f.message || [f.namespace, f.pod || f.domain].filter(Boolean).join('/'),
          }))}
        />
        {onNavigate && (
          <button type="button" className="overview-link" onClick={go('security-review')} style={{ marginTop: 8 }}>
            Correlate on Security Review ›
          </button>
        )}
      </Chapter>

      <Chapter eyebrow="Connect latency" title={pathTitle} tone={pathTone} link="Open Connect latency" onOpen={go('path')}
        figures={
          <>
            <Metric value={ps.connectionsMeasured ?? 0} label="connects timed" />
            <Metric value={congested} label="cwnd-pressure flows" />
            <Metric value={lossy} label="lost + retrans out" />
            <Metric value={pathAnoms.length} label="path signals" />
          </>
        }
      >
        <p>Measured TCP establishment and congestion-window pressure, observe-only.</p>
        <Signals items={pathAnoms} />
      </Chapter>

      <Chapter eyebrow="Drop diagnostics" title={dropTitle} tone={dropTone} link="Open Drop Diagnostics" onOpen={go('drops')} flip
        extra={<DropReasons nodes={drops?.nodes} />}
        figures={
          <>
            <Metric value={kernelDrops} label="kernel drop events" />
            <Metric value={ds.softnetDropped ?? 0} label="softnet dropped" />
            <Metric value={(ds.rxDropped ?? 0) + (ds.txDropped ?? 0)} label="iface rx+tx drops" />
            <Metric value={dropAnoms.length} label="drop signals" />
          </>
        }
      >
        <p>Kernel skb reasons, softnet pressure and interface counters, per node.</p>
        <Signals items={dropAnoms} />
      </Chapter>

      <Chapter eyebrow="Behavior insights" title={behaviorTitle} tone={behaviorTone} link="Open Insights" onOpen={go('insights')}
        figures={
          <>
            <Metric value={ins.dependencyEdges ?? 0} label="dependency edges" />
            <Metric value={ins.driftFindings ?? 0} label="behavior drift" />
            <Metric value={ins.rateDriftFindings ?? 0} label="rate anomalies" />
            <Metric value={ins.highExposure ?? 0} label="high exposure" />
          </>
        }
      >
        <p>Baselines and drift from exact eBPF counters. Drafts are review-only; Netra never auto-enforces learned policy.</p>
      </Chapter>

      {(() => {
        const activeAlerts = metricAlerts?.active || [];
        const crit = activeAlerts.filter((a: any) => String(a.status || '').toLowerCase().startsWith('crit')).length;
        const warn = activeAlerts.filter((a: any) => {
          const s = String(a.status || '').toLowerCase();
          return s === 'warning' || s === 'warn';
        }).length;
        const rate = metricAnomalies?.anomalyRate ?? metricAnomalies?.nodes?.[0]?.anomalyRate;
        const metricsTone = crit ? 'bad' : warn || (typeof rate === 'number' && rate > 5) ? 'warn' : 'idle';
        const metricsTitle = crit || warn
          ? `${crit} critical · ${warn} warning metric alert${crit + warn === 1 ? '' : 's'} (notify only).`
          : typeof rate === 'number'
            ? `Anomaly rate ${rate.toFixed(1)}% — charts and evidence only.`
            : 'Per-second metrics and anomaly rates. Alerts never apply policy.';
        return (
          <Chapter
            eyebrow="Metrics"
            title={metricsTitle}
            tone={metricsTone}
            link="Open Metrics"
            onOpen={go('metrics')}
            flip
            figures={
              <>
                <Metric value={crit} label="critical alerts" />
                <Metric value={warn} label="warning alerts" />
                <Metric value={typeof rate === 'number' ? `${rate.toFixed(1)}%` : '—'} label="anomaly rate" />
                <Metric value={activeAlerts.length} label="active alerts" />
              </>
            }
          >
            <p>
              Notify-only metric alerts and anomaly rates from the per-second platform. Never wired to mode, deny, or
              auto-mitigate.
            </p>
            {onNavigate && (
              <button type="button" className="overview-link" onClick={go('metric-alerts')} style={{ marginTop: 8 }}>
                Open Metric Alerts ›
              </button>
            )}
          </Chapter>
        );
      })()}

      <Reveal>
        <section className="overview-talking" aria-labelledby="overview-talking-title">
          <div className="overview-stage__head">
            <h2 id="overview-talking-title">Who is talking.</h2>
            {onNavigate && (
              <button type="button" className="overview-link" onClick={go('talkers')}>
                Open Top destinations ›
              </button>
            )}
          </div>
          <div className="overview-talking__grid">
            <RankedList title="Destinations" items={obs?.topDestinations || []} empty="No destinations observed yet." limit={6} />
            <RankedList title="DNS names" items={obs?.topDns || []} empty="No cleartext DNS observed yet." limit={6} />
            <RankedList title="Processes" items={obs?.topProcesses || []} empty="No socket processes observed yet." limit={6} />
          </div>
        </section>
      </Reveal>

      <Reveal>
        <section className="overview-platform" aria-label="Datapath capabilities">
          <ErrorNote error={err} />
          <ul>
            <li><span>Datapath</span><b>{data?.datapath || '—'}</b></li>
            <li><span>Fast path</span><b>{fp?.mode || '—'}</b></li>
            <li><span>Cilium</span><b>{data?.ciliumRequired ? 'Required' : 'Optional'}</b></li>
            <li><span>Hubble</span><b>{data?.hubble && data.hubble.enabled !== false ? 'Enabled' : 'Disabled'}</b></li>
            <li><span>Blocked reasons</span><b>{(obs?.blockReasons || []).length ? obs.blockReasons.slice(0, 2).map((x: any) => `${x.name} · ${x.count}`).join(', ') : 'none'}</b></li>
          </ul>
        </section>
      </Reveal>

      <div className="grid overview-ask">
        <AskNetra />
      </div>

      <p className="overview-closing">
        Cilium is an integration, not a dependency. With Cilium or Hubble installed, Netra can build CiliumNetworkPolicy and
        show Hubble flows — the standalone eBPF engine never depends on them.
      </p>
    </div>
  );
}
