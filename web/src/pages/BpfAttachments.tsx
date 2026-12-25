// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import PagePulse from '../components/kit/PagePulse';
import { countTone } from '../components/kit/tone';
import ErrorNote from '../components/ui/ErrorNote';
import { summarize, type BpfAttachResponse } from '../lib/bpfattach';

export default function BpfAttachments() {
  const [node, setNode] = useState('');
  const [data, setData] = useState<BpfAttachResponse | null>(null);
  const [err, setErr] = useState('');
  const [tick, setTick] = useState(0);

  const load = (current: () => boolean = () => true) => {
    const q = node.trim() ? `?node=${encodeURIComponent(node.trim())}` : '';
    api<any>(`/api/v1/ebpf/attachments${q}`)
      .then((x) => {
        if (!current()) return;
        setData(x);
        setErr('');
        setTick((t) => t + 1);
      })
      .catch((e) => { if (current()) setErr(String(e)); });
  };

  useEffect(() => {
    // Answers for an earlier node filter are dropped.
    let live = true;
    const tick = () => load(() => live);
    tick();
    const t = setInterval(tick, 15000);
    return () => { live = false; clearInterval(t); };
  }, [node]);

  const sum = useMemo(() => summarize(data), [data]);
  const nodes = sum.nodes;
  const allFindings = sum.findings;
  const missing = sum.missing;
  const foreign = sum.foreign;
  const netra = sum.netra;
  const rows = sum.rows;
  const notes = nodes.filter((n) => n.unavailable).map((n) => `${n.node}: ${n.unavailable}`);

  return (
    <div className="grid">
      <PagePulse
        headline={
          !data
            ? undefined
            : missing
            ? `${missing} expected Netra hook${missing === 1 ? '' : 's'} missing — restart the agent on that node; this board never reattaches.`
            : allFindings.length
              ? `${allFindings.length} attachment finding${allFindings.length === 1 ? '' : 's'} — inventory only.`
              : 'Read-only BPF attachment inventory. Cilium-owned programs are listed and never touched.'
        }
        tone={missing ? 'bad' : allFindings.length ? 'warn' : undefined}
        tick={tick}
        error={err || undefined}
        figures={[
          { label: 'nodes', value: data ? nodes.length : undefined },
          { label: 'netra programs', value: data ? netra : undefined },
          { label: 'expected missing', value: data ? missing : undefined, tone: missing ? 'bad' : undefined },
          { label: 'foreign', value: data ? foreign : undefined, tone: foreign ? countTone(foreign) : undefined },
          { label: 'findings', value: data ? allFindings.length : undefined },
        ]}
      />

      <section className="card span3">
        <p className="eyebrow">INVENTORY</p>
        <h2 className="card-title">What the kernel reports</h2>
        <p>
          This page never attaches, detaches, or replaces a program. Missing Netra hooks: restart the node agent.
          Cilium programs stay Cilium&apos;s.
        </p>
        <div className="filters" style={{ display: 'flex', gap: '0.75rem', marginTop: '0.75rem' }}>
          <label>
            Node <input value={node} onChange={(e) => setNode(e.target.value)} placeholder="optional" />
          </label>
          <button type="button" onClick={() => load()}>
            Refresh
          </button>
        </div>
      </section>

      {err && (
        <section className="card span3">
          <ErrorNote error={err} onRetry={() => void load()} />
        </section>
      )}

      <section className="card span3">
        <p className="eyebrow">FINDINGS</p>
        <h2 className="card-title">Hook drift</h2>
        {allFindings.length === 0 && <p className="empty-state">No attachment findings.</p>}
        <div className="list">
          {allFindings.slice(0, 40).map((f, i) => (
            <div className="agent wide" key={i}>
              <b>{f.kind || 'drift'}</b>
              <span className={`severity-badge ${f.severity || 'info'}`}>{f.severity || 'info'}</span>
              <span>{f.node || '—'}</span>
              <small>{f.message || ''}</small>
            </div>
          ))}
        </div>
      </section>

      <section className="card span3">
        <p className="eyebrow">ATTACHMENTS</p>
        <h2 className="card-title">Programs by interface / hook</h2>
        {notes.map((n) => (
          <p key={n} className="empty-state">
            {n}
          </p>
        ))}
        {rows.length === 0 && <p className="empty-state">No attachment rows yet — agents may still be reporting.</p>}
        {rows.length > 0 && (
          <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
            <div className="datahead obs">
              <span>NODE</span>
              <span>PROGRAM</span>
              <span>ATTACH</span>
              <span>IFACE</span>
              <span>OWNER</span>
              <span>MODE</span>
            </div>
            {rows.slice(0, 200).map((a, i) => (
              <div className="datarow obs" key={i}>
                <span>{a.node || '—'}</span>
                <span className="truncate" title={a.name}>
                  {a.name || '—'}
                </span>
                <span>{a.point}</span>
                <span>{a.iface}</span>
                <span>{a.owner}</span>
                <span>{a.mode || '—'}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
