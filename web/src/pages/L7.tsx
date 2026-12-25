import { l7SampleRows, l7SampleTotal } from '../lib/l7Sample';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import ExplainFinding from '../components/ExplainFinding';
import PagePulse from '../components/kit/PagePulse';
import { countTone } from '../components/kit/tone';
import { useRate } from '../components/kit/useSeries';
import { useSeries } from '../components/kit/useSeries';
import { navigate } from '../hooks/useInvestigation';
import ErrorNote from '../components/ui/ErrorNote';
import CollectingBanner from '../components/kit/CollectingBanner';
import EmptyState from '../components/kit/EmptyState';
import { SkeletonRows } from '../components/kit/Skeleton';
import { collectingState } from '../lib/pageState';

export default function L7() {
  const [data, setData] = useState<any>();
  const [cfg, setCfg] = useState<any>();
  const [sni, setSNI] = useState('');
  const [err, setErr] = useState('');
  const [tlsFP, setTlsFP] = useState<any>();
  const [encDNS, setEncDNS] = useState<any>();
  const [sampled, setSampled] = useState<any>();
  const [l7tls, setL7tls] = useState<any>();

  const [downgrades, setDowngrades] = useState<any>();
  const [red, setRed] = useState<any>();

  const load = () => Promise.all([
    api<any>('/api/v1/ebpf/l7?limit=200'),
    api<any>('/api/v1/ebpf/config'),
    api<any>('/api/v1/insights/protocol-downgrades'),
    api<any>('/api/v1/ebpf/tls-fingerprints?limit=30'),
    api<any>('/api/v1/ebpf/encrypted-dns?limit=30'),
    api<any>('/api/v1/l7/sampled?limit=30').catch(() => null),
    api<any>('/api/v1/l7/tls?limit=30').catch(() => null),
    api<any>('/api/v1/l7/red?limit=50').catch(() => null),
  ]).then(([d, c, dg, fp, ed, samp, lt, rd]) => {
    setRed(rd);
    setData(d); setCfg(c); setDowngrades(dg); setTlsFP(fp); setEncDNS(ed); setSampled(samp); setL7tls(lt); setErr('');
  }).catch(e => setErr(String(e)));

  useEffect(() => { void load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);

  async function mutate(path: string, name: string) {
    try {
      await api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
      setSNI('');
      await load();
    } catch (e) { setErr(String(e)); }
  }

  const sum = data?.summary || {};
  const tlsRate = useRate(data ? (sum.tlsHandshakes || 0) : undefined, data);
  const tlsSeries = useSeries(tlsRate, tlsRate === undefined ? undefined : data);
  const connections = useMemo(() => (data?.connections || []).slice(0, 200), [data]);

  const empty = (rows: any[] | undefined) => (data ? !(rows || []).length : undefined);
  const collecting = collectingState([empty(data?.tls), empty(data?.http), empty(data?.httpStatus), empty(connections), sampled ? !l7SampleRows(sampled).length : undefined]);
  const loadingFirst = !data && !err;

  return <div className="grid" aria-busy={loadingFirst}>
    {err && <section className="card span3"><ErrorNote error={err} onRetry={() => void load()} /></section>}

    <PagePulse
      headline={data ? ((sum.http5xx || 0) ? `${sum.http5xx} HTTP/1 5xx responses observed.` : `${(sum.uniqueSni || 0) + (sum.uniqueHttpHosts || 0)} named hosts seen — no payloads.`) : undefined}
      tone={data && (sum.http5xx || 0) ? 'warn' : undefined}
      tick={data}
      error={err || undefined}
      figures={[
        { label: 'TLS handshakes / s', value: tlsRate, series: tlsSeries },
        { label: 'unique SNI', value: data ? (sum.uniqueSni || 0) : undefined },
        { label: 'HTTP/1 requests', value: data ? (sum.httpRequests || 0) : undefined },
        { label: 'HTTP/1 5xx', value: data ? (sum.http5xx || 0) : undefined, tone: data ? countTone(sum.http5xx || 0) : undefined },
        { label: 'HTTP hosts', value: data ? (sum.uniqueHttpHosts || 0) : undefined },
        { label: 'blocked attempts', value: data ? `${sum.connectBlocked || 0} / ${sum.connectAttempts || 0}` : undefined, tone: data && (sum.connectBlocked || 0) ? 'warn' : undefined },
      ]}
    />

    <CollectingBanner state={collecting} />

    <section className="card span3">
      <p className="eyebrow">PROTOCOL DOWNGRADES</p><h2 className="card-title">TLS→cleartext correlation, baseline-relative</h2>
      <p>Workload/host pairs with TLS handshake history at baseline capture time that now also show cleartext HTTP to the same host. Coexistence-tolerant correlation, not a verdict — never read a finding here as a confirmed downgrade attack or MITM.</p>
      {downgrades?.l7Degraded && (
        <p className="warning">HTTP and SNI visibility is degraded on {(downgrades.l7DegradedNodes || []).join(', ') || 'one or more nodes'} — the TLS/HTTP BPF programs failed to load there. An empty result below does not mean "no downgrades"; it may only mean Netra can't see that node's TLS/HTTP traffic right now.</p>
      )}
      {!downgrades?.baselineCapturedAt && <p className="empty-state">No behavior baseline captured yet — this correlation needs one to compare against (see Insights → Behavior inventory).</p>}
      {downgrades?.baselineCapturedAt && !(downgrades.findings || []).length && <p className="empty-state">No workload/host pair with prior TLS history currently shows cleartext HTTP to the same host.</p>}
      <div className="list">
        {(downgrades?.findings || []).map((f: any, i: number) => (
          <div className={`insightrow ${f.severity}`} key={i}>
            <b>{f.severity}</b>
            <span className="truncate" title={f.source} aria-label={f.source}>{f.source}</span>
            <code>{f.host}</code>
            <small>{f.message}</small>
            <ExplainFinding page="l7" kind="protocol-downgrade" subject={f.source} message={f.message} severity={f.severity} />
          </div>
        ))}
      </div>
    </section>

    <section className="card span3">
      <p className="eyebrow">TLS SNI CONTAINMENT</p>
      <h2 className="card-title">Exact SNI deny</h2>
      <p>This is a leased emergency control. A rule only blocks when Netra successfully parses the exact SNI from a ClientHello in the current skb; unparsed, fragmented, ECH, or QUIC traffic fails open for this rule.</p>
      <div className="toolbar">
        <input aria-label="SNI to deny" value={sni} onChange={e => setSNI(e.target.value)} placeholder="telemetry.example.com" />
        <button className="primary" onClick={() => mutate('/api/v1/ebpf/sni', sni)} disabled={!sni.trim()}>Add SNI</button>
      </div>
      <div className="chips">{(cfg?.blockedSni || []).map((x: string) => <button key={x} aria-label={`Remove ${x}`} onClick={() => mutate('/api/v1/ebpf/sni/delete', x)}>{x} ×</button>)}</div>
    </section>

    <section className="card span3">
      <p className="eyebrow">JA3 / JA4</p>
      <h2 className="card-title">{tlsFP?.stats?.uniqueJa3 ?? 0} unique fingerprints</h2>
      <p>Always-on datapath ClientHello samples (and capture frames). Full boards under Security → Threat boards.</p>
      <div className="chips"><button type="button" onClick={() => navigate('surfaces', { query: 'tls' })}>Open Threat boards → TLS</button></div>
      {(tlsFP?.fingerprints || []).length === 0 && <p className="empty-state">No JA3 samples yet.</p>}
      <div className="list">
        {(tlsFP?.fingerprints || []).slice(0, 12).map((f: any, i: number) => (
          <div className="agent wide" key={f.ja3 || i}>
            <b className="truncate" title={f.ja3}>{f.sni || f.ja3}</b>
            <small>{f.ja4 || ''}{f.count != null ? ` · n=${f.count}` : ''}{f.node ? ` · ${f.node}` : ''}</small>
          </div>
        ))}
      </div>
    </section>

    <section className="card span3">
      <p className="eyebrow">ENCRYPTED DNS</p>
      <h2 className="card-title">DoT / DoH observe</h2>
      <p>Port 853 and known DoH hostnames via SNI/Host/DNS — no decryption. See Threat boards for the full board.</p>
      <div className="chips"><button type="button" onClick={() => navigate('surfaces', { query: 'encdns' })}>Open Threat boards → Encrypted DNS</button></div>
      {(() => {
        const hits = encDNS?.result?.hits || encDNS?.hits || encDNS?.result?.items || [];
        if (!hits.length) return <p className="empty-state">No DoT/DoH hits yet.</p>;
        return (
          <div className="list">
            {hits.slice(0, 12).map((h: any, i: number) => (
              <div className="agent wide" key={i}>
                <b className="truncate">{h.host || h.hostname || h.name || h.kind || 'hit'}</b>
                <small>{[h.kind, h.port, h.count != null ? `n=${h.count}` : ''].filter(Boolean).join(' · ')}</small>
              </div>
            ))}
          </div>
        );
      })()}
    </section>

    <section className="card span3">
      <p className="eyebrow">SAMPLED HTTP &amp; SNI</p>
      <h2 className="card-title">{l7SampleRows(sampled).length} sampled aggregates</h2>
      <p>GET /api/v1/l7/sampled — cleartext HTTP / TLS SNI samples. No payloads.</p>
      <div className="list">
        {!l7SampleRows(sampled).length && <p className="empty-state">No sampled HTTP or SNI events yet.</p>}
        {l7SampleRows(sampled).slice(0, 12).map((s, i) => (
          <div className="agent wide" key={i}>
            <b>{s.title}</b>
            <small>{s.detail}</small>
          </div>
        ))}
      </div>
      {l7SampleTotal(l7tls) > 0 && (
        <p className="kit-caption" style={{ marginTop: '0.5rem' }}>
          l7/tls sampled requests: {l7SampleTotal(l7tls)} (observe-only plaintext at OpenSSL, no payloads)
        </p>
      )}
    </section>

    <section className="card span3">
      <p className="eyebrow">SERVICE RED</p>
      <h2 className="card-title">Rate, errors and latency per service</h2>
      <p>Sampled plaintext traffic on the configured ports, last five minutes at most. Partial: TLS traffic is invisible here, the estimated rate is scaled from samples, and latency covers only unambiguous request/response pairs.</p>
      {!(red?.services || []).length && <p className="empty-state">{red && !red.nodesReporting ? 'L7 sampling is off (NETRA_L7_SAMPLE), so there is nothing to measure.' : 'No sampled service requests yet. That does not mean services are idle.'}</p>}
      {(red?.services || []).length > 0 && <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
        <div className="datahead obs"><span>SERVICE</span><span>PROTO:PORT</span><span>REQ/S (EST.)</span><span>ERRORS</span><span>P50 / P95 MS</span></div>
        {(red?.services || []).map((x: any) => {
          const who = `${x.namespace ? `${x.namespace}/` : ''}${x.workload || 'host/unresolved'}`;
          return <div className="datarow obs" key={`${who} ${x.protocol} ${x.port}`} title={(x.partial || []).join(', ')}>
            <span className="truncate" title={who} aria-label={who}>{who}</span>
            <span>{x.protocol}:{x.port}</span>
            <span>{Number(x.estimatedRatePerSec).toFixed(2)}</span>
            <span className={x.sampledErrors ? 'blocked' : ''}>{x.sampledResponses ? `${(x.errorRatio * 100).toFixed(1)}%` : 'n/a'}</span>
            <span>{x.latencySamples ? `${x.p50Ms} / ${x.p95Ms}` : 'n/a'}</span>
          </div>;
        })}
      </div>}
    </section>

    <section className="card span3">
      <p className="eyebrow">TOP IDENTITIES</p>
      <div className="chips">{(sum.topSni || []).slice(0, 12).map((x:any) => <span key={'s'+x.name}>TLS {x.name} · {x.count}</span>)}</div>
      <div className="chips">{(sum.topHttpHosts || []).slice(0, 12).map((x:any) => <span key={'h'+x.name}>HTTP {x.name} · {x.count}</span>)}</div>
      <div className="chips">{(sum.topRemotePorts || []).slice(0, 12).map((x:any) => <span key={'p'+x.name}>{x.name} · {x.count}</span>)}</div>
    </section>

    <section className="card span3">
      <p className="eyebrow">TLS CLIENTHELLO</p><h2 className="card-title">Parsed SNI metadata</h2>
      {(data?.tls || []).length === 0 && (loadingFirst ? <SkeletonRows rows={2} label="Loading TLS samples" /> : <EmptyState what="TLS ClientHello server names (SNI), no payloads." why="No handshake has been sampled yet." />)}
      {(data?.tls || []).length > 0 && <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
        <div className="datahead obs"><span>WORKLOAD</span><span>SNI</span><span>HANDSHAKES</span><span>BLOCKED</span><span>CGROUP</span></div>
        {(data?.tls || []).map((x:any, i:number) => {
          const who = x.namespace ? `${x.namespace}/${x.pod}` : 'node/unresolved';
          return <div className="datarow obs" key={i}>
            <span className="truncate" title={who} aria-label={who}>{who}</span><span className="truncate" title={x.sni} aria-label={x.sni}>{x.sni}</span><span>{x.handshakes}</span><span className={x.blocked ? 'blocked' : ''}>{x.blocked}</span><span>{x.cgroupId || 0}</span>
            <ExplainFinding page="l7" kind="sni" subject={who} message={x.sni} />
          </div>;
        })}
      </div>}
    </section>

    <section className="card span3">
      <p className="eyebrow">CLEARTEXT HTTP/1</p><h2 className="card-title">Method + host only</h2>
      {(data?.http || []).length === 0 && (loadingFirst ? <SkeletonRows rows={2} label="Loading HTTP samples" /> : <EmptyState what="Cleartext HTTP/1 request lines, no bodies." why="No unencrypted HTTP/1 request has been sampled yet." />)}
      {(data?.http || []).length > 0 && <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
        <div className="datahead obs"><span>WORKLOAD</span><span>METHOD</span><span>HOST</span><span>REQUESTS</span><span>CGROUP</span></div>
        {(data?.http || []).map((x:any, i:number) => {
          const who = x.namespace ? `${x.namespace}/${x.pod}` : 'node/unresolved';
          return <div className="datarow obs" key={i}>
            <span className="truncate" title={who} aria-label={who}>{who}</span><span>{x.method}</span><span className="truncate" title={x.host} aria-label={x.host}>{x.host}</span><span>{x.requests}</span><span>{x.cgroupId || 0}</span>
            <ExplainFinding page="l7" kind="http-host" subject={who} message={`${x.method || ''} ${x.host || ''}`} />
          </div>;
        })}
      </div>}
    </section>

    <section className="card span3">
      <p className="eyebrow">HTTP/1 STATUS</p><h2 className="card-title">Status line at the start of the packet</h2>
      <p>Cleartext HTTP/1.0 and HTTP/1.1 only. A split status line, HTTP/2, and HTTP/3 are not counted. The reason phrase is not stored.</p>
      {(data?.httpStatus || []).length === 0 && (loadingFirst ? <SkeletonRows rows={2} label="Loading HTTP status lines" /> : <EmptyState what="HTTP/1 response status lines." why="No cleartext response has been sampled yet." />)}
      {(data?.httpStatus || []).length > 0 && <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
        <div className="datahead obs"><span>WORKLOAD</span><span>STATUS</span><span>CLASS</span><span>COUNT</span><span>CGROUP</span></div>
        {(data?.httpStatus || []).map((x: any, i: number) => {
          const who = x.namespace ? `${x.namespace}/${x.pod}` : 'node/unresolved';
          const klass = x.status ? `${Math.floor(x.status / 100)}xx` : '';
          return <div className="datarow obs" key={i}>
            <span className="truncate" title={who} aria-label={who}>{who}</span>
            <span className={x.status >= 500 ? 'blocked' : ''}>{x.status}</span>
            <span>{klass}</span>
            <span>{x.count}</span>
            <span>{x.cgroupId || 0}</span>
          </div>;
        })}
      </div>}
    </section>

    <section className="card span3">
      <p className="eyebrow">SOCKET ATTEMPTS</p><h2 className="card-title">Exact destination counters</h2>
      {connections.length === 0 && (loadingFirst ? <SkeletonRows rows={2} label="Loading socket attempts" /> : <EmptyState what="Outbound socket connect attempts." why="No attempt has been sampled yet." />)}
      {connections.length > 0 && <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
        <div className="datahead obs"><span>WORKLOAD</span><span>PROTO</span><span>REMOTE</span><span>ATTEMPTS</span><span>BLOCKED</span></div>
        {connections.map((x:any, i:number) => {
          const who = x.namespace ? `${x.namespace}/${x.pod}` : `cgroup ${x.cgroupId || 0}`;
          return <div className="datarow obs" key={i}>
            <span className="truncate" title={who} aria-label={who}>{who}</span><span>{x.protocol}</span><span>{x.remoteIp}:{x.remotePort}</span><span>{x.attempts}</span><span className={x.blocked ? 'blocked' : ''}>{x.blocked}</span>
          </div>;
        })}
      </div>}
    </section>
  </div>;
}
