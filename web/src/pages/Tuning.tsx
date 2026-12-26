// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { api } from '../api';
import PagePulse from '../components/kit/PagePulse';
import Sparkline from '../components/Sparkline';
import ErrorNote from '../components/ui/ErrorNote';
import { evidenceText, gaugeTone, needsHostPID, stageState, type Suggestion, type TuningNode, type TuningReport } from '../lib/tuning';
import '../styles/tuning.css';

const WINDOWS = ['5m', '15m', '1h'];
const COMMANDS = [
  ['apply', 'Apply now (until reboot)'],
  ['persist', 'Keep after reboot'],
  ['verify', 'Verify'],
  ['undo', 'Undo'],
] as const;

function SuggestionCard({ s, stage }: { s: Suggestion; stage: string }) {
  return (
    <li className="tune-card">
      <div className="tune-card__head">
        <span className="tune-rank" aria-label={`rank ${s.rank}`}>{s.rank}</span>
        <h3>{s.title}</h3>
        <span className={`severity-badge ${s.severity}`}>{s.severity}</span>
        <span className="tune-chip">{stage}</span>
      </div>
      <p className="tune-change">
        <code>{s.tunable}</code>
        <b>{s.current}</b>
        {s.suggested ? (
          <>
            <span aria-hidden="true">→</span>
            <b className="tune-to">{s.suggested}</b>
            <span className="tune-chip">{s.direction === 'decrease' ? '↓ decrease' : '↑ increase'}</span>
          </>
        ) : (
          <span className="tune-chip">no value proposed</span>
        )}
      </p>
      <ul className="tune-evidence" aria-label="Evidence">
        {s.evidence.map((e) => (
          <li key={e.name}>
            {evidenceText(e)} <small>{e.scope}</small>
          </li>
        ))}
      </ul>
      <p>{s.why}</p>
      <p className="tune-tradeoff">
        <b>Trade-off.</b> {s.tradeoff}
      </p>
      <details>
        <summary>Commands (run by you, never by Netra)</summary>
        {COMMANDS.map(([key, label]) =>
          s.commands[key] ? (
            <div key={key}>
              <span className="tune-label">{label}</span>
              <pre tabIndex={0}>{s.commands[key]}</pre>
            </div>
          ) : null,
        )}
      </details>
    </li>
  );
}

function NodeView({ n }: { n: TuningNode }) {
  const [stage, setStage] = useState('');
  const label = (id: string) => n.stages.find((s) => s.id === id)?.label || id;
  const shown = n.suggestions.filter((s) => !stage || s.stage === stage);
  const blocked = n.notTunable.filter((s) => !stage || s.stage === stage);
  return (
    <>
      <section className="card span3">
        <p className="eyebrow">PACKET PATH · {n.node}</p>
        <h2 className="card-title">NIC to application</h2>
        <p className="kit-caption">
          {n.warming ? 'Warming up: loss rates need two reports.' : `Loss over the last ${Math.round(n.windowSeconds)} s.`} Select a stage to filter the list below.
        </p>
        <ol className="tune-path">
          {n.stages.map((s) => {
            const st = stageState(s, n);
            const count = n.suggestions.filter((x) => x.stage === s.id).length;
            return (
              <li key={s.id} className={`tune-stage tune-stage--${st.tone}${s.id === 'neighbour' ? ' tune-stage--egress' : ''}${s.id === 'app' ? ' tune-stage--last' : ''}`}>
                <button type="button" aria-pressed={stage === s.id} onClick={() => setStage(stage === s.id ? '' : s.id)}>
                  <span className="tune-stage__name">{s.label}</span>
                  <b>
                    <i aria-hidden="true">{st.mark}</i> {st.text}
                  </b>
                  {s.trend && s.trend.some((v) => v > 0) && <Sparkline values={s.trend} width={120} height={28} unit="drops per second" name={s.label} />}
                  <small>{count ? `${count} suggestion${count === 1 ? '' : 's'}` : ' '}</small>
                </button>
              </li>
            );
          })}
        </ol>
      </section>

      <section className="card span3">
        <p className="eyebrow">USED VERSUS LIMIT</p>
        <h2 className="card-title">Tables, queues and descriptors</h2>
        <div className="tune-gauges">
          {n.gauges.map((g) => (
            <div className={`tune-gauge tune-gauge--${gaugeTone(g)}`} key={g.id}>
              <span>{g.label}</span>
              <b>{g.known ? `${Math.round(g.percent)}%` : 'unknown'}</b>
              <div className="tune-meter" role="meter" aria-label={g.label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={g.known ? Math.min(100, Math.round(g.percent)) : undefined} aria-valuetext={g.known ? `${g.used} of ${g.limit}` : 'unknown'}>
                {g.known && <i style={{ width: `${Math.min(100, g.percent)}%` }} />}
              </div>
              <small>
                {g.known ? `${g.used.toLocaleString('en-US')} of ${g.limit.toLocaleString('en-US')}` : 'could not be read'} · {g.scope}
              </small>
            </div>
          ))}
        </div>
        {needsHostPID(n) && (
          <p className="kit-caption" role="note">
            Open-file limits and the network namespace check are unknown because the agent does not run in the host PID namespace. To enable them with Helm:{' '}
            <code>helm upgrade netra ./helm/netra --reuse-values --set agent.hostPID=true</code>. This lets the privileged agent see every process on the node,
            including their environment variables; read docs/tuning-advisor.md first.
          </p>
        )}
      </section>

      <section className="card span3">
        <p className="eyebrow">SUGGESTIONS{stage ? ` · ${label(stage)}` : ''}</p>
        <h2 className="card-title">Ranked by urgency</h2>
        {!shown.length && (
          <p className="empty-state">{n.warming ? 'No suggestion yet: waiting for a second report.' : `No change is supported by the evidence${stage ? ' at this stage' : ''}.`}</p>
        )}
        <ol className="tune-list">
          {shown.map((s) => (
            <SuggestionCard key={s.id} s={s} stage={label(s.stage)} />
          ))}
        </ol>
        {blocked.length > 0 && (
          <>
            <h3 className="tune-subhead">Loss that no setting will fix</h3>
            <ul className="tune-list">
              {blocked.map((x) => (
                <li className="tune-card" key={x.title + x.evidence[0]?.name}>
                  <div className="tune-card__head">
                    <h3>{x.title}</h3>
                    <span className="tune-chip">not tunable</span>
                    <span className="tune-chip">{label(x.stage)}</span>
                  </div>
                  <ul className="tune-evidence">
                    {x.evidence.map((e) => (
                      <li key={e.name}>{evidenceText(e)}</li>
                    ))}
                  </ul>
                  <p>{x.why}</p>
                </li>
              ))}
            </ul>
          </>
        )}
        <p className="kit-caption">
          Network namespace: {n.netns}. Process scan: {n.processScope === 'host' ? 'host' : "the agent's own PID namespace only"}.
        </p>
        {n.unknown.length > 0 && (
          <details>
            <summary>{n.unknown.length} source{n.unknown.length === 1 ? '' : 's'} unreadable (unknown, not zero)</summary>
            <p className="kit-caption tune-wrap">{n.unknown.join(', ')}</p>
          </details>
        )}
      </section>
    </>
  );
}

export default function Tuning() {
  const [data, setData] = useState<TuningReport>();
  const [err, setErr] = useState('');
  const [window, setWindow] = useState('5m');
  const [node, setNode] = useState('');
  useEffect(() => {
    let live = true;
    const load = () =>
      api<TuningReport>(`/api/v1/tuning?window=${window}`)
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

  const nodes = data?.nodes || [];
  const current = nodes.find((n) => n.node === node) || nodes[0];
  const all = nodes.flatMap((n) => n.suggestions);
  const critical = all.filter((s) => s.severity === 'critical').length;
  const warming = nodes.filter((n) => n.warming).length;
  const headline = !data
    ? undefined
    : !nodes.length
      ? 'No node is reporting tuning data.'
      : all.length
        ? `${all.length} change${all.length === 1 ? '' : 's'} supported by evidence.`
        : warming
          ? 'Warming up: loss rates need two reports.'
          : 'No change is supported by the evidence.';

  return (
    <div className="grid">
      {err && (
        <section className="card span3">
          <ErrorNote error={err} />
        </section>
      )}
      <PagePulse
        headline={headline}
        tone={data && nodes.length ? (critical ? 'bad' : all.length ? 'warn' : warming ? undefined : 'ok') : undefined}
        tick={data}
        error={err || undefined}
        figures={[
          { label: 'nodes', value: data ? nodes.length : undefined },
          { label: 'critical', value: data ? critical : undefined, tone: critical ? 'bad' : undefined },
          { label: 'warnings', value: data ? all.length - critical : undefined, tone: all.length - critical ? 'warn' : undefined },
          { label: 'not tunable', value: data ? nodes.reduce((a, n) => a + n.notTunable.length, 0) : undefined },
        ]}
      />
      <div className="tune-controls span3">
        <label>
          Node{' '}
          <select value={current?.node || ''} onChange={(e) => setNode(e.target.value)}>
            {nodes.map((n) => (
              <option key={n.node} value={n.node}>
                {n.node} ({n.suggestions.length})
              </option>
            ))}
          </select>
        </label>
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
      {current && <NodeView key={current.node} n={current} />}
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
