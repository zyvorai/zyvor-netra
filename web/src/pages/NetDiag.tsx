// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { api } from '../api';
import PagePulse from '../components/kit/PagePulse';
import ErrorNote from '../components/ui/ErrorNote';
import ExplainFaults from '../components/ExplainFaults';
import { allFindings, headline, type NetDiagFinding, type NetDiagReport } from '../lib/netdiag';
import '../styles/tuning.css';

const WINDOWS = ['5m', '15m', '1h'];
const COMMANDS = [
  ['check', 'Check'],
  ['fix', 'Fix'],
  ['verify', 'Verify'],
  ['undo', 'Undo'],
] as const;

function FindingCard({ f }: { f: NetDiagFinding }) {
  return (
    <li className="tune-card">
      <div className="tune-card__head">
        <h3>{f.title}</h3>
        <span className={`severity-badge ${f.severity}`}>{f.severity}</span>
        <span className="tune-chip">{f.area}</span>
      </div>
      <ul className="tune-evidence" aria-label="Evidence">
        {f.evidence.map((e) => (
          <li key={e}>{e}</li>
        ))}
      </ul>
      <p>{f.hint}</p>
      {f.tradeoff && (
        <p className="tune-tradeoff">
          <b>Trade-off.</b> {f.tradeoff}
        </p>
      )}
      <details>
        <summary>Commands (run by you, never by Netra)</summary>
        {COMMANDS.map(([key, label]) =>
          f.commands[key] ? (
            <div key={key}>
              <span className="tune-label">{label}</span>
              <pre tabIndex={0}>{f.commands[key]}</pre>
            </div>
          ) : null,
        )}
      </details>
    </li>
  );
}

function Findings({ items }: { items: NetDiagFinding[] }) {
  return (
    <ol className="tune-list">
      {items.map((f, i) => (
        <FindingCard key={`${f.id}/${f.subject || ''}/${i}`} f={f} />
      ))}
    </ol>
  );
}

export default function NetDiag() {
  const [data, setData] = useState<NetDiagReport>();
  const [err, setErr] = useState('');
  const [window, setWindow] = useState('5m');
  useEffect(() => {
    let live = true;
    const load = () =>
      api<NetDiagReport>(`/api/v1/netdiag?window=${window}`)
        .then((d) => {
          if (!live) return;
          setData(d);
          setErr('');
        })
        .catch((e) => live && setErr(String(e)));
    load();
    const t = setInterval(load, 15000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [window]);

  const all = data ? allFindings(data) : [];
  const critical = all.filter((f) => f.severity === 'critical').length;
  const warming = data?.nodes.filter((n) => n.warming).length || 0;

  return (
    <div className="grid">
      {err && (
        <section className="card span3">
          <ErrorNote error={err} />
        </section>
      )}
      <PagePulse
        headline={data ? headline(data) : undefined}
        tone={data && data.nodes.length ? (critical ? 'bad' : all.length ? 'warn' : warming ? undefined : 'ok') : undefined}
        tick={data}
        error={err || undefined}
        figures={[
          { label: 'nodes', value: data ? data.nodes.length : undefined },
          { label: 'critical', value: data ? critical : undefined, tone: critical ? 'bad' : undefined },
          { label: 'warnings', value: data ? all.length - critical : undefined, tone: all.length - critical ? 'warn' : undefined },
        ]}
      />
      <div className="tune-controls span3">
        <label>
          Window{' '}
          <select value={window} onChange={(e) => setWindow(e.target.value)}>
            {WINDOWS.map((w) => (
              <option key={w} value={w}>
                {w}
              </option>
            ))}
          </select>
        </label>
      </div>
      <ExplainFaults window={window} />
      {data && (data.cluster.length > 0 || data.clusterUnknown.length > 0) && (
        <section className="card span3">
          <p className="eyebrow">CLUSTER</p>
          <h2 className="card-title">Services</h2>
          <Findings items={data.cluster} />
          {data.clusterUnknown.length > 0 && <p className="kit-caption">Unknown: {data.clusterUnknown.join(', ')}.</p>}
        </section>
      )}
      {data?.nodes.map((n) => (
        <section className="card span3" key={n.node}>
          <p className="eyebrow">NODE</p>
          <h2 className="card-title">{n.node}</h2>
          <p className="kit-caption">{n.warming ? 'Warming up: counter findings need two reports.' : `Counters over the last ${Math.round(n.windowSeconds)} s.`}</p>
          {n.findings.length ? <Findings items={n.findings} /> : <p className="empty-state">No finding in what could be read.</p>}
          {n.unknown.length > 0 && (
            <details>
              <summary>
                {n.unknown.length} source{n.unknown.length === 1 ? '' : 's'} unreadable (unknown, not zero)
              </summary>
              <p className="kit-caption tune-wrap">{n.unknown.join(', ')}</p>
            </details>
          )}
        </section>
      ))}
      {data && (
        <ul className="kit-caption span3">
          {data.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
