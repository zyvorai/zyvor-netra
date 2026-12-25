// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { navigate, useRoute } from '../hooks/useInvestigation';
import { experienceLatencyParts } from '../lib/latency';
import { surfaceRowHandoff } from '../lib/surfaceHandoff';
import PagePulse from '../components/kit/PagePulse';
import ErrorNote from '../components/ui/ErrorNote';
import { BOARDS, pickList, type Board } from '../lib/surfaceBoards';

const GROUPS = ['Encrypted', 'Fit', 'Threat', 'Ops', 'Fleet'];

function rowLabel(row: any, boardId: string): string {
  if (boardId === 'experience') return [row.namespace, row.pod || row.workload].filter(Boolean).join('/') || row.node || '';
  if (boardId === 'destrisk') return row.destination || row.host || '';
  if (boardId === 'compliance' && row.controls) return row.name || row.id || 'pack';
  return (
    row.ja3 ||
    row.sni ||
    row.host ||
    row.hostname ||
    row.name ||
    row.title ||
    row.id ||
    row.source ||
    row.destination ||
    row.category ||
    row.node ||
    row.tenant ||
    row.cluster ||
    row.check ||
    row.domain ||
    row.label ||
    ''
  );
}

function rowMeta(row: any, boardId: string): string {
  const parts: string[] = [];
  if (row.severity) parts.push(String(row.severity));
  if (row.status && boardId === 'shadow') parts.push(String(row.status));
  if (row.ja4) parts.push(`ja4 ${String(row.ja4).slice(0, 18)}…`);
  if (row.ech) parts.push('ECH');
  if (row.count != null) parts.push(`n=${row.count}`);
  if (row.packets != null) parts.push(`pkts ${row.packets}`);
  if (row.score != null) parts.push(`score ${row.score}`);
  if (row.riskScore != null) parts.push(`risk ${row.riskScore}`);
  if (row.coverageScore != null) parts.push(`coverage ${row.coverageScore}`);
  if (row.category) parts.push(String(row.category));
  if (row.label && boardId !== 'ainet') parts.push(String(row.label));
  if (row.kind) parts.push(String(row.kind));
  if (row.mode) parts.push(String(row.mode));
  if (row.operation) parts.push(String(row.operation));
  if (row.cli) parts.push(String(row.cli));
  if (boardId === 'experience') parts.push(...experienceLatencyParts(row));
  // The Experience API sends "retransmissions"; other boards send "retransmits".
  if ((row.retransmits ?? row.retransmissions) != null) parts.push(`retrans ${row.retransmits ?? row.retransmissions}`);
  if (row.dnsFailures != null) parts.push(`dnsFail ${row.dnsFailures}`);
  if (row.uniqueDestinations != null) parts.push(`uniqDst ${row.uniqueDestinations}`);
  if (row.externalDestinations != null) parts.push(`ext ${row.externalDestinations}`);
  if (row.intelHit) parts.push('intel');
  if (row.aiRelated) parts.push('ai');
  if (row.node && boardId !== 'clusters') parts.push(String(row.node));
  if (row.namespace && row.pod) parts.push(`${row.namespace}/${row.pod}`);
  if (Array.isArray(row.reasons) && row.reasons.length) parts.push(row.reasons.slice(0, 3).join(', '));
  if (Array.isArray(row.signals) && row.signals.length) parts.push(row.signals.slice(0, 2).join(', '));
  if (Array.isArray(row.steps) && row.steps.length) parts.push(String(row.steps[0]));
  if (row.message) parts.push(String(row.message));
  if (row.note && !row.message) parts.push(String(row.note));
  if (row.rationale && Array.isArray(row.rationale)) parts.push(row.rationale.slice(0, 2).join('; '));
  if (row.findingType) parts.push(String(row.findingType));
  if (row.at || row.observedAt || row.time) parts.push(String(row.at || row.observedAt || row.time));
  return parts.filter(Boolean).join(' · ');
}

export default function Surfaces() {
  const route = useRoute();
  const [group, setGroup] = useState(GROUPS[0]);
  const [boardId, setBoardId] = useState(BOARDS[0].id);
  const [filter, setFilter] = useState('');
  const [data, setData] = useState<any>();
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  const boards = BOARDS.filter((b) => b.group === group);
  const active = BOARDS.find((b) => b.id === boardId) || boards[0] || BOARDS[0];

  useEffect(() => {
    const q = (route.scope.query || '').trim();
    if (!q) return;
    const hit = BOARDS.find((b) => b.id === q || b.id === q.replace(/^board=/, ''));
    if (hit) {
      setGroup(hit.group);
      setBoardId(hit.id);
    }
  }, [route.scope.query]);

  useEffect(() => {
    if (!active?.id) return;
    if (route.scope.query === active.id) return;
    navigate('surfaces', { query: active.id });
  }, [active?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!boards.some((b) => b.id === boardId)) setBoardId(boards[0]?.id || BOARDS[0].id);
  }, [group]); // eslint-disable-line react-hooks/exhaustive-deps

  // The board on screen. An answer for a board since left is dropped.
  const shownPath = useRef(active?.path);
  shownPath.current = active?.path;
  const load = () => {
    if (!active) return;
    const current = () => shownPath.current === active.path;
    setLoading(true);
    api<any>(active.path)
      .then((d) => {
        if (!current()) return;
        setData(d);
        setErr('');
      })
      .catch((e) => { if (current()) setErr(String(e)); })
      .finally(() => { if (current()) setLoading(false); });
  };

  useEffect(() => {
    setData(undefined);
    setErr('');
    load();
    const t = setInterval(load, 20000);
    return () => clearInterval(t);
  }, [active?.path]); // eslint-disable-line react-hooks/exhaustive-deps

  const list = useMemo(() => {
    const raw = pickList(data, active?.listKeys || []);
    // Compliance packs → flatten controls when present.
    if (active?.id === 'compliance' && raw.some((p) => Array.isArray(p?.controls))) {
      const flat: any[] = [];
      for (const p of raw) {
        for (const c of p.controls || []) flat.push({ ...c, pack: p.name || p.id });
      }
      if (flat.length) return flat;
    }
    const q = filter.trim().toLowerCase();
    if (!q) return raw;
    return raw.filter((row) => {
      const hay = `${rowLabel(row, active?.id || '')} ${rowMeta(row, active?.id || '')}`.toLowerCase();
      return hay.includes(q);
    });
  }, [data, active, filter]);

  const note = data?.note || active?.note || '';
  const statsBits: string[] = [];
  if (data?.stats) {
    if (data.stats.uniqueJa3 != null) statsBits.push(`${data.stats.uniqueJa3} unique JA3`);
    if (data.stats.enabled === false) statsBits.push('detector off');
  }
  if (data?.count != null) statsBits.push(`${data.count} items`);
  if (data?.uniqueJa3 != null) statsBits.push(`${data.uniqueJa3} unique JA3`);
  if (data?.echSightings != null) statsBits.push(`${data.echSightings} ECH`);
  if (data?.rare != null) statsBits.push(`${data.rare} rare`);
  if (data?.headline) statsBits.push(String(data.headline));
  if (data?.coverageScore != null) statsBits.push(`coverage ${data.coverageScore}`);
  if (data?.capped) statsBits.push('capped');
  if (data?.recommendation) statsBits.push(String(data.recommendation));

  return (
    <div className="grid">
      <PagePulse
        headline={active ? `${active.label}: ${list.length} row${list.length === 1 ? '' : 's'}.` : undefined}
        tick={data}
        error={err || undefined}
        figures={[
          { label: 'boards', value: BOARDS.length },
          { label: 'rows on this board', value: data ? list.length : undefined },
          ...(data?.uniqueJa3 != null ? [{ label: 'unique JA3', value: data.uniqueJa3 as number }] : []),
          ...(data?.rare != null ? [{ label: 'rare', value: data.rare as number, tone: data.rare ? ('warn' as const) : undefined }] : []),
          ...(data?.echSightings != null ? [{ label: 'ECH sightings', value: data.echSightings as number }] : []),
          ...(data?.capped ? [{ label: 'capped', value: 1, tone: 'warn' as const }] : []),
        ]}
      />
      <section className="card span3">
        <p className="eyebrow">OBSERVE-ONLY SURFACES</p>
        <h2 className="card-title">P1–P5 metadata boards</h2>
        <p>Encrypted traffic, fit maps, threat heuristics, and fleet rollups — review-only, no decrypt, no payload export.</p>
        <div className="chips surfaces-groups" role="group" aria-label="Surface groups">
          {GROUPS.map((g) => (
            <button
              key={g}
              type="button"
              className={`${group === g ? 'primary' : ''} surfaces-group surfaces-group--${g.toLowerCase()}`}
              aria-pressed={group === g}
              onClick={() => setGroup(g)}
            >
              {g}
            </button>
          ))}
        </div>
        <div className="chips" role="group" aria-label="Boards" style={{ marginTop: '0.75rem' }}>
          {boards.map((b) => (
            <button key={b.id} type="button" className={active?.id === b.id ? 'primary' : ''} aria-pressed={active?.id === b.id} onClick={() => setBoardId(b.id)}>
              {b.label}
            </button>
          ))}
        </div>
        <div className="filters" style={{ marginTop: '0.75rem' }}>
          <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter host / JA3 / severity…" aria-label="Filter board rows" />
          <button
            type="button"
            className="btn-secondary"
            disabled={!data}
            onClick={() => {
              const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `netra-surfaces-${active?.id || 'board'}.json`;
              a.click();
              URL.revokeObjectURL(url);
            }}
          >
            Export JSON
          </button>
          {active?.id === 'tls' || active?.id === 'tls-risk' ? (
            <button type="button" className="btn-secondary" onClick={() => navigate('tls-fingerprints')}>
              TLS fingerprints page
            </button>
          ) : null}
          {active?.id === 'ainet' || active?.id === 'appcat' || active?.id === 'shadow' ? (
            <button type="button" className="btn-secondary" onClick={() => navigate('security-review')}>
              Security Review
            </button>
          ) : null}
          {active?.id === 'automitigate' || active?.id === 'automitigate-preview' ? (
            <button type="button" className="btn-secondary" onClick={() => navigate('detect')}>
              Detect
            </button>
          ) : null}
          {active?.id === 'reasons' ? (
            <button type="button" className="btn-secondary" onClick={() => navigate('drop-reasons')}>
              Drops by reason page
            </button>
          ) : null}
        </div>
      </section>

      <section className="card span3">
        <p className="eyebrow">{active?.group?.toUpperCase()}</p>
        <h2 className="card-title">
          {active?.label}
          {statsBits.length > 0 && <small> · {statsBits.join(' · ')}</small>}
          {data?.capped && <span className="severity-badge warning"> capped</span>}
        </h2>
        {note && <p>{note}</p>}
        {loading && <p className="empty-state">Loading…</p>}
        <ErrorNote error={err} onRetry={() => void load()} />
        {!loading && !err && list.length === 0 && <p className="empty-state">{active?.empty || 'No rows yet — observe traffic or wait for agent sync.'}</p>}
        <div className="list">
          {list.slice(0, 200).map((row, i) => {
            const label = rowLabel(row, active?.id || '') || `row ${i + 1}`;
            const meta = rowMeta(row, active?.id || '');
            const sev = String(row.severity || '').toLowerCase();
            const handoff = active ? surfaceRowHandoff(active.id, row) : null;
            return (
              <div className={`agent wide${sev ? ` insightrow ${sev}` : ''}`} key={`${label}-${i}`}>
                <b className="truncate" title={label}>
                  {label}
                </b>
                {sev && <span className={`severity-badge ${sev === 'high' || sev === 'critical' ? 'warning' : 'info'}`}>{sev}</span>}
                {meta && <small>{meta}</small>}
                {handoff && (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => navigate(handoff.page, handoff.scope)}
                  >
                    {handoff.label} →
                  </button>
                )}
              </div>
            );
          })}
        </div>
        {list.length > 0 && (
          <p>
            <small>
              Showing {Math.min(list.length, 200)} of {list.length} · <code>{active?.path.split('?')[0]}</code>
            </small>
          </p>
        )}
      </section>
    </div>
  );
}
