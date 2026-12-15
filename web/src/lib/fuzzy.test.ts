// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { fuzzyScore, rankItems, type RankItem } from './fuzzy';

const items: RankItem[] = [
  { id: 'overview', label: 'Overview', group: 'Overview' },
  { id: 'deny-leases', label: 'Deny Leases', group: 'Security', blurb: 'Leased deny rules' },
  { id: 'drops', label: 'Drops', group: 'Network' },
  { id: 'drop-reasons', label: 'Drops by reason', group: 'Network' },
  { id: 'audit', label: 'Audit', group: 'Security', keywords: ['trail'] },
];

describe('fuzzyScore', () => {
  it('orders prefix over word start over inside over scattered', () => {
    const pre = fuzzyScore('dro', 'Drops');
    const word = fuzzyScore('lea', 'Deny Leases');
    const mid = fuzzyScore('eas', 'Deny Leases');
    const sub = fuzzyScore('dls', 'Deny Leases');
    expect(pre).toBeGreaterThan(word);
    expect(word).toBeGreaterThan(mid);
    expect(mid).toBeGreaterThan(sub);
    expect(sub).toBeGreaterThan(0);
  });
  it('rejects missing letters, wrong order and one-letter scatter', () => {
    expect(fuzzyScore('xyz', 'Drops')).toBe(-1);
    expect(fuzzyScore('sd', 'Drops')).toBe(-1);
    expect(fuzzyScore('z', 'Drops')).toBe(-1);
  });
});

describe('rankItems', () => {
  it('lists recents first on an empty query, ignoring unknown ids', () => {
    expect(rankItems(items, '', ['audit', 'gone', 'drops']).map((i) => i.id)).toEqual(['audit', 'drops', 'overview', 'deny-leases', 'drop-reasons']);
  });
  it('fuzzy-matches and puts the best first', () => {
    expect(rankItems(items, 'dl')[0].id).toBe('deny-leases');
    expect(rankItems(items, 'drops')[0].id).toBe('drops');
    expect(rankItems(items, 'trail')[0].id).toBe('audit');
    expect(rankItems(items, 'qqq')).toEqual([]);
  });
  it('matches a blurb only as a substring', () => {
    expect(rankItems(items, 'leased').map((i) => i.id)).toContain('deny-leases');
    expect(rankItems(items, 'lsd').map((i) => i.id)).not.toContain('deny-leases');
  });
  it('breaks a tie toward the recent one', () => {
    const tie: RankItem[] = [{ id: 'a', label: 'Net A', group: 'x' }, { id: 'b', label: 'Net B', group: 'x' }];
    expect(rankItems(tie, 'net', ['b']).map((i) => i.id)).toEqual(['b', 'a']);
  });
});
