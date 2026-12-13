// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { filterPages, isPaletteShortcut, isSearchShortcut, pageLabel, paletteEntries } from './palette';

describe('palette', () => {
  it('lists every page in the menu once', () => {
    const all = paletteEntries();
    expect(all.length).toBeGreaterThanOrEqual(50);
    expect(new Set(all.map((e) => e.page)).size).toBe(all.length);
  });

  it('ranks label prefixes before description matches', () => {
    const hits = filterPages('congestion');
    expect(hits[0].page).toBe('congestion');
    // Drops only mentions Congestion Map in its description, so it ranks after the label match.
    expect(hits.findIndex((h) => h.page === 'drops')).toBeGreaterThan(0);
  });

  it('matches a page id and returns nothing for gibberish', () => {
    expect(filterPages('deny-leases')[0].page).toBe('deny-leases');
    expect(filterPages('zzzzqq')).toEqual([]);
    expect(filterPages('  ').length).toBe(paletteEntries().length);
  });

  it('still finds a renamed page by its old name', () => {
    const first = (q: string) => filterPages(q)[0]?.page;
    expect(first('surfaces')).toBe('surfaces');
    expect(first('talkers')).toBe('talkers');
    expect(first('netlink')).toBe('netlink');
    expect(first('l7')).toBe('l7');
    expect(first('scorecard')).toBe('scorecard');
    expect(first('flow observe')).toBe('flow-observe');
    expect(first('ja3')).toBe('tls-fingerprints');
    expect(first('handoff')).toBe('handoff');
    expect(first('hubble')).toBe('flows');
  });

  it('names pages for the tab title', () => {
    expect(pageLabel('deny-leases')).toBe('Deny Leases');
    expect(pageLabel('nope')).toBe('Netra');
  });

  it('recognises the shortcuts and leaves typing alone', () => {
    const k = { key: 'k', ctrlKey: true, metaKey: false, altKey: false };
    expect(isPaletteShortcut(k)).toBe(true);
    expect(isPaletteShortcut({ ...k, ctrlKey: false, metaKey: true })).toBe(true);
    expect(isPaletteShortcut({ ...k, ctrlKey: false })).toBe(false);
    const slash = { key: '/', ctrlKey: false, metaKey: false, altKey: false };
    expect(isSearchShortcut(slash, { tagName: 'DIV' })).toBe(true);
    expect(isSearchShortcut(slash, { tagName: 'INPUT' })).toBe(false);
    expect(isSearchShortcut(slash, { tagName: 'DIV', isContentEditable: true })).toBe(false);
  });
});
