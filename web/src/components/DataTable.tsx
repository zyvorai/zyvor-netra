import { useMemo, useState, type ReactNode } from 'react';
import { ariaSort, barPercent, nextSort, sortRows, visibleSlice, type SortState } from '../lib/dropTable';
import { count } from './kit/format';
import '../styles/drops.css';

export type Col<R> = {
  key: string;
  label: string;
  numeric?: boolean;
  /** Draws a proportional inline bar behind the number, scaled to the column max. */
  bar?: boolean;
  render?: (r: R) => ReactNode;
  /** Text shown in the cell title tooltip when the content truncates. */
  title?: (r: R) => string;
};

/** Compact sortable table: sticky header, aria-sort buttons, truncating cells with title tooltips, and a show-more control. */
export default function DataTable<R extends Record<string, any>>({ rows, cols, initial, caption, limit = 10, empty }: { rows: R[]; cols: Col<R>[]; initial: SortState<string>; caption: string; limit?: number; empty?: string }) {
  const [sort, setSort] = useState<SortState<string>>(initial);
  const [expanded, setExpanded] = useState(false);
  const sorted = useMemo(() => sortRows(rows, sort), [rows, sort]);
  const { shown, hidden } = visibleSlice(sorted, expanded, limit);
  const maxes = useMemo(() => Object.fromEntries(cols.filter((c) => c.bar).map((c) => [c.key, Math.max(0, ...rows.map((r) => Number(r[c.key]) || 0))])), [rows, cols]);
  const numericKeys = cols.filter((c) => c.numeric).map((c) => c.key);
  if (!rows.length) return empty ? <p className="empty-state">{empty}</p> : null;
  return (
    <div className="dt-wrap" tabIndex={0} role="group" aria-label={`${caption}, scrollable`}>
      <table className="dt">
        <caption className="dt-sr">{caption}</caption>
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c.key} scope="col" className={c.numeric ? 'num' : undefined} aria-sort={ariaSort(sort, c.key)}>
                <button type="button" className="dt-sort" onClick={() => setSort(nextSort(sort, c.key, numericKeys))}>
                  {c.label}
                  <span className="dt-arrow" aria-hidden="true">{sort.key === c.key ? (sort.dir === 'asc' ? '▲' : '▼') : ''}</span>
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {shown.map((r, i) => (
            <tr key={i}>
              {cols.map((c) => {
                const text = c.title ? c.title(r) : String(r[c.key] ?? '');
                const v = c.numeric ? count(r[c.key]) : (r[c.key] || '—');
                return (
                  <td key={c.key} className={c.numeric ? 'num' : undefined} title={c.numeric ? undefined : text || undefined}>
                    {c.bar && <span className="dt-bar" aria-hidden="true" style={{ width: `${barPercent(Number(r[c.key]) || 0, maxes[c.key])}%` }} />}
                    <span className="dt-val">{c.render ? c.render(r) : v}</span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {(hidden > 0 || expanded) && rows.length > limit && (
        <button type="button" className="btn-secondary dt-more" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
          {expanded ? 'Show fewer' : `Show ${hidden} more`}
        </button>
      )}
    </div>
  );
}
