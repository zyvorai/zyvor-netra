import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { navigate } from '../hooks/useInvestigation';
import LiveFlowTerminal from '../components/LiveFlowTerminal';
import PodExec from '../components/PodExec';
import PodLogs from '../components/PodLogs';
import VMVnc from '../components/VMVnc';
import { hasGlob, matchGlob } from '../lib/glob';
import { ListEmpty, Toolbar } from '../components/Toolbar';
import PagePulse from '../components/kit/PagePulse';
import { ToneDot } from '../components/kit/tone';
import { Boxes, MousePointerClick } from 'lucide-react';
import ErrorNote from '../components/ui/ErrorNote';
import { useMessage } from '../hooks/useMessage';
import { runOnceSafe } from '../lib/runOnce';
import { latestTicket } from '../lib/latest';

type Kind = 'pod' | 'vm';
type Detail = {
  kind: Kind;
  name: string;
  namespace: string;
  phase?: string;
  node?: string;
  podIP?: string;
  podName?: string;
  running?: boolean;
  labels?: Record<string, string>;
  containers?: { name: string; ready?: boolean }[];
  defaultContainer?: string;
  recommendedSelector: Record<string, string>;
  lockdownPolicy: string;
  lockedDown: boolean;
  policies: { name: string; namespace: string; lockdown: boolean }[];
  policyNote?: string;
};

const PAGE_SIZES = [50, 100, 200] as const;

export default function Workloads({ kind }: { kind: Kind }) {
  const [ns, setNs] = useState('');
  const [q, setQ] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [loaded, setLoaded] = useState<unknown>(undefined);
  const [selected, setSelected] = useState<any>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const { msg, setMsg, isError: msgIsError, fail: failMsg } = useMessage();
  const [candidate, setCandidate] = useState('');
  const [receipt, setReceipt] = useState<any>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<(typeof PAGE_SIZES)[number]>(50);
  const [consoleEnabled, setConsoleEnabled] = useState(false);
  const title = kind === 'pod' ? 'Pods' : 'VMs';
  // One state-changing request at a time, and any failure shown (these used to reject unhandled and the page stayed silent).
  const mutating = useRef(false);
  const [busy, setBusy] = useState(false);
  const once = (fn: () => Promise<unknown>) => void runOnceSafe(mutating, fn, failMsg, setBusy);
  const nextOpen = useRef(latestTicket()).current;
  // Bumped on every selection: a policy, receipt or result that arrives for an earlier one is dropped.
  const selection = useRef(0);
  const nextList = useRef(latestTicket()).current;

  const nsTrim = ns.trim();
  const nsIsGlob = hasGlob(nsTrim);
  const apiNs = nsTrim && !nsIsGlob ? nsTrim : '';

  useEffect(() => {
    void api<{ consoleEnabled?: boolean }>('/api/v1/status')
      .then((s) => setConsoleEnabled(!!s.consoleEnabled))
      .catch(() => setConsoleEnabled(false));
  }, []);

  async function refresh() {
    try {
      const qs = apiNs ? `?namespace=${encodeURIComponent(apiNs)}` : '';
      const path = kind === 'pod' ? `/api/v1/pods${qs}` : `/api/v1/vms${qs}`;
      const current = nextList();
      const x = await api<any>(path);
      if (!current()) return;
      setItems(x.items || []);
      setLoaded(x);
    } catch (e) {
      failMsg(e);
    }
  }

  useEffect(() => {
    void refresh();
  }, [apiNs, kind]);

  useEffect(() => {
    setPage(1);
  }, [ns, q, kind, pageSize]);

  async function open(x: any) {
    selection.current++;
    setSelected(x);
    setDetail(null);
    setCandidate('');
    setReceipt(null);
    setMsg('');
    const current = nextOpen();
    try {
      const d = await api<Detail>(
        `/api/v1/workloads/${kind}/${encodeURIComponent(x.namespace)}/${encodeURIComponent(x.name)}`
      );
      if (current()) setDetail(d);
    } catch (e) {
      if (!current()) return;
      failMsg(e);
    }
  }

  const filtered = useMemo(() => {
    return items.filter((x) => {
      if (nsIsGlob && !matchGlob(nsTrim, x.namespace || '')) return false;
      const needle = q.trim();
      if (!needle) return true;
      if (hasGlob(needle)) {
        return (
          matchGlob(needle, x.name || '') ||
          matchGlob(needle, x.node || '') ||
          matchGlob(needle, x.podIP || '')
        );
      }
      return (
        matchGlob(needle, x.name || '', { substring: true }) ||
        matchGlob(needle, x.node || '', { substring: true }) ||
        matchGlob(needle, x.podIP || '', { substring: true })
      );
    });
  }, [items, nsIsGlob, nsTrim, q]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize;
  const pageItems = filtered.slice(start, start + pageSize);
  const showingFrom = filtered.length === 0 ? 0 : start + 1;
  const showingTo = Math.min(start + pageSize, filtered.length);

  async function lockdown() {
    if (!detail) return;
    const sel = selection.current;
    const x = await api<any>('/api/v1/policies/lockdown', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        namespace: detail.namespace,
        name: detail.name,
        kind,
        selector: detail.recommendedSelector,
      }),
    });
    if (sel !== selection.current) return;
    setCandidate(JSON.stringify(x));
    setReceipt(null);
    setMsg('Lockdown policy generated. Preflight before apply.');
  }

  async function preflight() {
    if (!candidate) return;
    const sel = selection.current;
    const x = await api<any>('/api/v1/policies/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: candidate,
    });
    if (sel !== selection.current) return;
    setReceipt(x);
    setMsg(x.dryRun?.passed ? 'Preflight passed.' : 'Preflight failed.');
  }

  async function apply() {
    if (!candidate || !receipt?.receipt?.token) return;
    const risk = (receipt.plan?.risk || 'low').toLowerCase();
    const target = detail ? `${detail.namespace}/${detail.name}` : '';
    if (['high', 'critical'].includes(risk) && !confirm(`Risk ${risk}. Apply the lockdown policy for ${target}?`)) return;
    const sel = selection.current;
    const headers: any = {
      'Content-Type': 'application/json',
      'X-Netra-Plan-Token': receipt.receipt.token,
    };
    if (['high', 'critical'].includes(risk)) headers['X-Netra-Confirm-Risk'] = risk;
    await api('/api/v1/policies/apply?dryRun=false', { method: 'POST', headers, body: candidate });
    // open() clears the message, so it is set after; and a selection made meanwhile is left alone.
    if (selected && sel === selection.current) await open(selected);
    await refresh();
    setMsg(`Applied to ${target}.`);
  }

  async function unlock() {
    if (!detail || !confirm(`Unlock ${detail.namespace}/${detail.name}?`)) return;
    const sel = selection.current;
    await api(
      `/api/v1/policies/lockdown/${encodeURIComponent(detail.namespace)}/${encodeURIComponent(detail.name)}`,
      { method: 'DELETE' }
    );
    if (selected && sel === selection.current) await open(selected);
    await refresh();
    setMsg(`Unlocked ${detail.namespace}/${detail.name}.`);
  }

  const isRunning = (x: any) => x.running || x.phase === 'Running';
  const isDone = (x: any) => x.phase === 'Succeeded';
  const running = items.filter(isRunning).length;
  const unhealthy = items.filter((x) => !isRunning(x) && !isDone(x)).length;
  const locked = items.filter((x) => x.lockedDown).length;
  const namespaces = new Set(items.map((x) => x.namespace)).size;
  const noun = kind === 'pod' ? 'pod' : 'VM';

  return (
    <div className="grid">
      <PagePulse
        headline={loaded ? (unhealthy ? `${unhealthy} of ${items.length} ${noun}s are pending or failing.` : `All ${items.length} ${noun}s healthy.`) : undefined}
        tone={loaded && unhealthy ? 'warn' : undefined}
        tick={loaded}
        error={msgIsError ? msg : undefined}
        figures={[
          { label: `${noun}s`, value: loaded ? items.length : undefined },
          { label: 'running', value: loaded ? running : undefined },
          { label: 'pending or failing', value: loaded ? unhealthy : undefined, tone: loaded ? (unhealthy ? 'warn' : 'ok') : undefined },
          { label: 'namespaces', value: loaded ? namespaces : undefined },
          { label: 'locked down', value: loaded ? locked : undefined },
        ]}
      />
      <section className="card span3">
        <p className="eyebrow">FILTERS</p>
        <h2 className="card-title">{title} inventory</h2>
        <Toolbar
          search={q}
          onSearchChange={setQ}
          placeholder="search name / node / IP"
          trailing={
            <>
              <input
                className="input-field"
                value={ns}
                placeholder="namespace (all, kube-*)"
                aria-label="namespace"
                onChange={(e) => setNs(e.target.value)}
              />
              <button className="btn-refresh" onClick={refresh}>Refresh</button>
            </>
          }
        />
        {msgIsError ? <ErrorNote error={msg} onRetry={() => void refresh()} /> : msg && <p>{msg}</p>}
      </section>
      <section className="card span2">
        <h2 className="card-title">{title}</h2>
        <div className="toolbar">
          <label>
            Per page{' '}
            <select
              value={pageSize}
              onChange={(e) => setPageSize(Number(e.target.value) as (typeof PAGE_SIZES)[number])}
            >
              {PAGE_SIZES.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <span>
            Showing {showingFrom}–{showingTo} of {filtered.length}
          </span>
          {totalPages > 1 && (
            <>
              <button className="btn-secondary" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
                Prev
              </button>
              <span>
                Page {safePage} / {totalPages}
              </span>
              <button className="btn-next" disabled={safePage >= totalPages} onClick={() => setPage(safePage + 1)}>
                Next
              </button>
            </>
          )}
        </div>
        {pageItems.length === 0 && !loaded && msgIsError && (
          <ListEmpty compact icon={Boxes} title={`${kind === 'pod' ? 'Pods' : 'VMs'} could not be listed`} description="The message above says why. Nothing is wrong with the filters; retry once the controller can reach the cluster." />
        )}
        {pageItems.length === 0 && !(!loaded && msgIsError) && (
          <ListEmpty
            compact
            icon={Boxes}
            title={loaded && items.length === 0 ? `No ${kind === 'pod' ? 'pods' : 'VMs'} in the cluster view` : `No ${kind === 'pod' ? 'pods' : 'VMs'} match these filters.`}
            description={loaded && items.length === 0 ? 'The cluster returned an empty list.' : 'Clear the search or widen the namespace pattern.'}
          />
        )}
        <div className="list">
          {pageItems.map((x) => {
            const subtitle = `${x.namespace}${x.node ? ` · ${x.node}` : ''}${x.podIP ? ` · ${x.podIP}` : ''}`;
            return (
              <button key={`${x.namespace}/${x.name}`} onClick={() => open(x)}>
                <span>
                  <b className="truncate" title={x.name} aria-label={x.name}>{x.name}</b>
                  <small className="truncate" title={subtitle} aria-label={subtitle}>{subtitle}</small>
                </span>
                <span>
                  <ToneDot tone={x.lockedDown ? 'bad' : isRunning(x) ? 'ok' : isDone(x) ? 'idle' : 'warn'} />
                  {x.lockedDown ? 'LOCKED' : x.phase || (x.running ? 'Running' : '—')}
                </span>
              </button>
            );
          })}
        </div>
      </section>
      <section className="card">
        <h2 className="card-title">Entity</h2>
        {selected && <button onClick={() => navigate('workloads', { namespace: selected.namespace, pod: kind === 'pod' ? selected.name : (selected.podName || ''), node: selected.node || '', query: '' })}>Inspect native network evidence</button>}
        {detail ? (
          <>
            <p>
              <b>
                {detail.namespace}/{detail.name}
              </b>
            </p>
            <p>
              {detail.node}
              {detail.podIP ? ` · ${detail.podIP}` : ''}
            </p>
            {detail.policyNote && <p className="kit-caption">{detail.policyNote}</p>}
            <div className="toolbar">
              <button className="danger" onClick={() => once(lockdown)} disabled={detail.lockedDown || busy}>
                Lock down
              </button>
              <button className="btn-success" onClick={() => once(unlock)} disabled={!detail.lockedDown || busy}>
                Unlock
              </button>
              <button className="btn-secondary" onClick={() => once(preflight)} disabled={!candidate || busy}>
                Preflight
              </button>
              <button className="primary" onClick={() => once(apply)} disabled={!receipt?.receipt?.token || busy}>
                Apply
              </button>
            </div>
          </>
        ) : (
          <ListEmpty compact icon={MousePointerClick} title={`Select a ${kind}.`} description="Its identity, lockdown state and live flows appear here." />
        )}
      </section>
      {detail && consoleEnabled && kind === 'pod' && (
        <>
          <PodLogs
            namespace={detail.namespace}
            name={detail.name}
            containers={detail.containers}
            defaultContainer={detail.defaultContainer}
          />
          <PodExec
            namespace={detail.namespace}
            name={detail.name}
            containers={detail.containers}
            defaultContainer={detail.defaultContainer}
          />
        </>
      )}
      {detail && consoleEnabled && kind === 'vm' && (
        <VMVnc namespace={detail.namespace} name={detail.name} />
      )}
      {detail && (
        <section className="card span3">
          <h2 className="card-title">
            Live flows for {detail.namespace}/{detail.name}
          </h2>
          <LiveFlowTerminal
            initial={{
              namespace: detail.namespace,
              pod: detail.podName || detail.name,
              direction: 'EGRESS',
            }}
            lockedScope
            showFilters
          />
        </section>
      )}
    </div>
  );
}
