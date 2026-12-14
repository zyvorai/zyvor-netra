import { useEffect, useState } from 'react';
import { api } from '../api';
import { shortDuration } from '../lib/time';

type Lease = { mode?: string; scopeMode?: string; remainingSeconds?: number; active?: boolean; expired?: boolean; note?: string };

const dur = shortDuration;

export default function LeaseClock() {
  const [l, setL] = useState<Lease>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const load = () => api<Lease>('/api/v1/lease').then((x) => { setL(x); setFailed(false); }).catch(() => setFailed(true));
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, []);
  return (
    <section className="card span3">
      <p className="eyebrow">LEASE CLOCK</p>
      <h2 className="card-title">{!l ? (failed ? 'Lease state unavailable' : 'Loading lease state…') : l.active ? `Enforce lease: ${dur(l.remainingSeconds || 0)} remaining` : l.expired ? 'Enforce lease expired' : 'No enforce lease'}</h2>
      <p>{!l ? (failed ? 'The controller did not answer, so whether enforcement is leased is not known. Check the Firewall page.' : '') : l.note || 'Observe-only. All custom enforcement auto-reverts to observe when its lease expires.'}</p>
      <div className="list">
        <div className="agent wide"><b>Mode</b><span>{l ? l.mode || 'observe' : '—'}</span><small>{l?.scopeMode || 'scope n/a'}</small></div>
      </div>
    </section>
  );
}
