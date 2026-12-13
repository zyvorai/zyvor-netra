import { useEffect, useState } from 'react';
import { api } from '../api';
import BlockedEvents from '../components/BlockedEvents';
import SIEMExports from '../components/SIEMExports';
import PagePulse from '../components/kit/PagePulse';
import { auditActionClass, filterAudit } from '../lib/audit';
import ErrorNote from '../components/ui/ErrorNote';
import Time from '../components/ui/Time';
import { CopyValue } from '../components/ui/CopyButton';
import { Toolbar, ListEmpty } from '../components/Toolbar';
import { navigate } from '../hooks/useInvestigation';

export default function Audit() {
  const [items, setItems] = useState<any[]>([]);
  const [timeline, setTimeline] = useState<any>();
  const [tick, setTick] = useState<number>();
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const load = () => {
    api<any>('/api/v1/audit?limit=200').then((x) => { setItems(x.items || []); setTick(Date.now()); setErr(''); }).catch((e) => setErr(String(e)));
    api<any>('/api/v1/incidents/timeline').then(setTimeline).catch(() => {});
  };
  useEffect(load, []);
  const shown = filterAudit(items, q);
  const dayAgo = Date.now() - 24 * 3600 * 1000;
  const lastDay = items.filter((x) => new Date(x.at).getTime() >= dayAgo).length;
  const actors = new Set(items.map((x) => x.actor)).size;
  const healthChanges = (timeline?.entries || []).filter((e: any) => e.kind === 'digest-transition').length;
  return (
    <div className="grid">
      <PagePulse
        headline={tick ? (items.length ? `${lastDay} control-plane action${lastDay === 1 ? '' : 's'} in the last 24 hours.` : 'No control-plane actions recorded yet.') : undefined}
        tick={tick}
        error={err || undefined}
        live={false}
        figures={[
          { label: 'audit events', value: tick ? items.length : undefined },
          { label: 'last 24h', value: tick ? lastDay : undefined },
          { label: 'actors', value: tick ? actors : undefined },
          { label: 'health changes', value: timeline ? healthChanges : undefined },
        ]}
      />
      <section className="card span3">
        <p className="eyebrow">INCIDENT TIMELINE</p>
        <h2 className="card-title">What happened, in order</h2>
        <p>Merges the audit log with cluster-health-signature transitions into plain sentences — never raw counters.</p>
        <div className="chips">
          <button type="button" className="btn-secondary" onClick={() => navigate('incident-timeline')}>
            Full timeline page →
          </button>
          <button type="button" className="btn-secondary" onClick={() => navigate('handoff')}>
            Shift handoff
          </button>
        </div>
        {timeline?.prose && <p>{timeline.prose}</p>}
        <div className="list">
          {(timeline?.entries || []).length === 0 && <p className="empty-state">No timeline entries yet.</p>}
          {(timeline?.entries || []).slice(0, 100).map((e: any, i: number) => (
            <div className="agent wide" key={i}>
              <b>{e.kind === 'digest-transition' ? 'health change' : 'action'}</b>
              <span><Time value={e.at} /></span>
              <small>{e.text}</small>
            </div>
          ))}
        </div>
      </section>

      <section className="card span3">
        <p className="eyebrow">CONTROL PLANE</p>
        <h2 className="card-title">Netra control-plane audit</h2>
        <ErrorNote error={err} onRetry={load} />
        {items.length === 0 && !err && (
          <ListEmpty
            compact
            title="No audit events recorded yet"
            description="Every change made through the console, netractl or the API (deny rules, mode changes, policy applies, captures) is recorded here with who did it. Make a change, or check back after one."
          />
        )}
        {items.length > 0 && (
          <Toolbar search={q} onSearchChange={setQ} placeholder="Filter by actor, action or target" searchLabel="Filter audit events" trailing={<span role="status">{q ? `${shown.length} of ${items.length} events` : `${items.length} events`}</span>} />
        )}
        {items.length > 0 && shown.length === 0 && (
          <ListEmpty compact title="No audit events match" description={`Nothing in the latest ${items.length} events contains “${q}”. Clear the filter or try fewer words.`} action={<button type="button" className="btn-secondary" onClick={() => setQ('')}>Clear filter</button>} />
        )}
        {shown.length > 0 && (
          <div className="datatable-scroll" tabIndex={0} role="group" aria-label="Scrollable table">
            <div className="datahead audit">
              <span>TIME</span>
              <span>ACTOR</span>
              <span>ACTION</span>
              <span>TARGET</span>
            </div>
            {shown.map((x, i) => (
              <div className="datarow audit" key={i}>
                <span><Time value={x.at} /></span>
                <span className="truncate" title={x.actor} aria-label={x.actor}>{x.actor}</span>
                <span className={auditActionClass(x.action)}>{x.action}</span>
                <span><CopyValue value={x.target} label="target" /></span>
              </div>
            ))}
          </div>
        )}
      </section>
      <BlockedEvents />
      <SIEMExports />
    </div>
  );
}
