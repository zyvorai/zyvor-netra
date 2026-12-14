import { describe, expect, it } from 'vitest';
import { ariaSort, barPercent, dropRows, nextSort, reasonCategory, shortReason, sortRows, tcpFlowRows, visibleSlice } from './dropTable';

describe('dropTable', () => {
  it('categorises reasons', () => {
    expect(reasonCategory('SKB_DROP_REASON_NETFILTER_DROP')).toBe('policy');
    expect(reasonCategory('SKB_DROP_REASON_NOMEM')).toBe('resource');
    expect(reasonCategory('SKB_DROP_REASON_TCP_CSUM')).toBe('protocol');
    expect(reasonCategory('SKB_DROP_REASON_NEIGH_FAILED')).toBe('network');
    expect(reasonCategory('whatever')).toBe('other');
    expect(reasonCategory(undefined)).toBe('other');
  });
  it('shortens reasons', () => {
    expect(shortReason('SKB_DROP_REASON_TCP_CSUM')).toBe('TCP_CSUM');
    expect(shortReason('')).toBe('drop');
  });
  it('builds rows and blanks endpoints without addresses', () => {
    const r = dropRows([{ reason: 'A', location: 'f', count: 3, node: 'n1', src: '10.0.0.1', srcPort: 80, dst: '10.0.0.2' }, { reason: 'B', count: 1 }]);
    expect(r[0].endpoints).toBe('10.0.0.1:80 → 10.0.0.2');
    expect(r[1].endpoints).toBe('');
    expect(r[1].hasAddr).toBe(false);
  });
  it('sorts stably with count tiebreak, without mutating', () => {
    const rows = [{ reason: 'b', count: 1 }, { reason: 'a', count: 1 }, { reason: 'a', count: 9 }];
    const out = sortRows(rows, { key: 'reason', dir: 'asc' });
    expect(out.map((x) => x.count)).toEqual([9, 1, 1]);
    expect(rows[0].reason).toBe('b');
    expect(sortRows(rows, { key: 'count', dir: 'desc' })[0].count).toBe(9);
  });
  it('toggles sort direction', () => {
    expect(nextSort({ key: 'count', dir: 'desc' }, 'count')).toEqual({ key: 'count', dir: 'asc' });
    expect(nextSort({ key: 'count', dir: 'desc' }, 'reason')).toEqual({ key: 'reason', dir: 'asc' });
    expect(nextSort({ key: 'reason', dir: 'asc' }, 'count')).toEqual({ key: 'count', dir: 'desc' });
    expect(ariaSort({ key: 'count', dir: 'desc' }, 'count')).toBe('descending');
    expect(ariaSort({ key: 'count', dir: 'desc' }, 'node')).toBe('none');
  });
  it('computes bar percents', () => {
    expect(barPercent(50, 100)).toBe(50);
    expect(barPercent(0, 100)).toBe(0);
    expect(barPercent(1, 10000)).toBe(2);
    expect(barPercent(5, 0)).toBe(0);
  });
  it('slices with a hidden count', () => {
    expect(visibleSlice([1, 2, 3], false, 2)).toEqual({ shown: [1, 2], hidden: 1 });
    expect(visibleSlice([1, 2, 3], true, 2).hidden).toBe(0);
    expect(visibleSlice([1], false, 2).hidden).toBe(0);
  });
  it('builds tcp rows', () => {
    const r = tcpFlowRows([{ src: '10.0.0.1', srcPort: 1, dst: '10.0.0.2', dstPort: 2, retransmits: 4, node: 'n' }]);
    expect(r[0]).toEqual({ flow: '10.0.0.1:1 → 10.0.0.2:2', retransmits: 4, rstSent: 0, rstReceived: 0, node: 'n' });
    expect(tcpFlowRows(undefined)).toEqual([]);
  });
});
