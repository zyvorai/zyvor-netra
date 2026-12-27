// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { api } from '../api';
import ErrorNote from './ui/ErrorNote';
import { explainHeadline, STEPS, TIMING_LABEL, type ExplainReport, type Explanation } from '../lib/netdiag';

function Card({ e }: { e: Explanation }) {
  return (
    <li className="tune-card">
      <div className="tune-card__head">
        <h3>{e.what}</h3>
        <span className={`severity-badge ${e.severity}`}>{e.severity}</span>
        <span className="tune-chip">{e.node || 'cluster'}</span>
      </div>
      <p className="kit-caption">How we know ({TIMING_LABEL[e.timing]}):</p>
      <ul className="tune-evidence" aria-label="Evidence">
        {e.howWeKnow.map((x, i) => (
          <li key={i}>{x}</li>
        ))}
      </ul>
      <p>
        <b>Likely cause</b> (confidence: {e.confidence}). {e.likelyCause}
      </p>
      {e.note && <p>{e.note}</p>}
      {e.tradeoff && (
        <p className="tune-tradeoff">
          <b>Trade-off.</b> {e.tradeoff}
        </p>
      )}
      <details>
        <summary>What to try, verify and undo (run by you, never by Netra)</summary>
        {STEPS.map(([key, label]) =>
          e[key] ? (
            <div key={key}>
              <span className="tune-label">{label}</span>
              <pre tabIndex={0}>{e[key]}</pre>
            </div>
          ) : null,
        )}
      </details>
    </li>
  );
}

// ExplainFaults loads only when asked, and asks the model only on a click.
export default function ExplainFaults({ window }: { window: string }) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<ExplainReport>();
  const [overview, setOverview] = useState<ExplainReport & { window: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    if (!open) return;
    let live = true;
    setData(undefined);
    setOverview(undefined);
    const load = () =>
      api<ExplainReport>(`/api/v1/netdiag/explain?window=${window}`)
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
  }, [open, window]);

  const summarise = () => {
    setBusy(true);
    api<ExplainReport>(`/api/v1/netdiag/explain?window=${window}&rewrite=true`)
      .then((d) => setOverview({ ...d, window }))
      .catch((e) => setErr(String(e)))
      .finally(() => setBusy(false));
  };

  return (
    <section className="card span3">
      <p className="eyebrow">EXPLAIN</p>
      <h2 className="card-title">Faults in plain words</h2>
      <p className="kit-caption">What is wrong, how we know, the likely cause and what to try, from the diagnostics, tuning advisor and drop attribution.</p>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? 'Hide explanations' : 'Explain the faults'}
      </button>
      {open && (
        <>
          {err && <ErrorNote error={err} />}
          {data && <p>{explainHeadline(data)}</p>}
          {data?.rewriteAvailable && data.explanations.length > 0 && (
            <button type="button" onClick={summarise} disabled={busy}>
              {busy ? 'Asking the model…' : 'Add an AI overview (sends findings without addresses or names)'}
            </button>
          )}
          {overview?.window === window && overview.narrative && (
            <p className="tune-wrap">
              <b>AI overview, unverified</b> ({overview.narrativeModel}). {overview.narrative}
            </p>
          )}
          {overview?.window === window && overview.narrativeError && <p className="kit-caption">{overview.narrativeError}</p>}
          {data && data.explanations.length > 0 && (
            <ol className="tune-list">
              {data.explanations.map((e, i) => (
                <Card key={`${e.node}/${e.source}/${e.id}/${e.subject || ''}/${i}`} e={e} />
              ))}
            </ol>
          )}
          {data && data.notChecked.length > 0 && (
            <details>
              <summary>
                Not checked ({data.notChecked.length}): not the same as healthy
              </summary>
              <ul className="kit-caption tune-wrap">
                {data.notChecked.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}
