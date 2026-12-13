// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { pages } from './investigation';
import { hubbleIsOff, navGroups, visibleNavGroups } from './navGroups';

const navPages = navGroups.flatMap((g) => (g.page ? [g.page] : (g.children || []).map((c) => c.page)));

describe('navGroups', () => {
  it('makes every routable page reachable from the menu', () => {
    for (const p of pages) expect(navPages, `page "${p}" is missing from the nav`).toContain(p);
  });

  it('only links to real pages', () => {
    for (const p of navPages) expect(pages as readonly string[], `nav links to unknown page "${p}"`).toContain(p);
  });

  it('gives every menu link a label and a blurb', () => {
    for (const g of navGroups) {
      for (const c of g.children || []) {
        expect(c.label.trim(), `label for ${c.page}`).not.toBe('');
        expect(c.blurb.trim(), `blurb for ${c.page}`).not.toBe('');
      }
    }
  });
});

describe('Hubble stream in the menu', () => {
  const links = (groups: ReturnType<typeof visibleNavGroups>) => groups.flatMap((g) => (g.children || []).map((c) => c.page));

  it('is listed while Hubble is on and dropped while it is off', () => {
    expect(links(visibleNavGroups(false))).toContain('flows');
    expect(links(visibleNavGroups(true))).not.toContain('flows');
    expect(links(visibleNavGroups(true))).toContain('flow-observe');
  });

  it('only counts Hubble as off when the controller says it is disabled', () => {
    expect(hubbleIsOff({ hubbleError: 'Hubble integration is disabled; Netra standalone eBPF remains available' })).toBe(true);
    expect(hubbleIsOff({ hubbleError: 'rpc error: code = Unavailable desc = name resolver error' })).toBe(false);
    expect(hubbleIsOff({})).toBe(false);
    expect(hubbleIsOff(undefined)).toBe(false);
  });
});

