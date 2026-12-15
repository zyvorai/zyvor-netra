// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { hoverOpensMenus, matchesCoarsePointer, matchesMenuLayout, navLayout, NAV_MENU_QUERY } from './responsive';

describe('navLayout', () => {
  it('collapses to the menu button at 900px and below', () => {
    for (const w of [320, 375, 600, 768, 900]) expect(navLayout(w)).toBe('menu');
  });
  it('uses the scrolling strip from 901px to 1020px', () => {
    for (const w of [901, 1000, 1020]) expect(navLayout(w)).toBe('strip');
  });
  it('leaves desktop widths alone', () => {
    for (const w of [1021, 1280, 2560]) expect(navLayout(w)).toBe('full');
  });
  it('treats unknown widths as desktop', () => {
    for (const w of [0, -1, NaN, Infinity]) expect(navLayout(w)).toBe('full');
  });
});

describe('hoverOpensMenus', () => {
  it('only opens on hover with a fine pointer outside the collapsed menu', () => {
    expect(hoverOpensMenus('full', false)).toBe(true);
    expect(hoverOpensMenus('strip', false)).toBe(true);
    expect(hoverOpensMenus('menu', false)).toBe(false);
    expect(hoverOpensMenus('full', true)).toBe(false);
    expect(hoverOpensMenus('strip', true)).toBe(false);
  });
});

describe('media query helpers', () => {
  it('ask matchMedia with the shared queries', () => {
    const seen: string[] = [];
    const win = { matchMedia: (q: string) => ({ matches: (seen.push(q), q === NAV_MENU_QUERY) }) } as unknown as Window;
    expect(matchesMenuLayout(win)).toBe(true);
    expect(matchesCoarsePointer(win)).toBe(false);
    expect(seen).toEqual([NAV_MENU_QUERY, '(pointer: coarse)']);
  });
  it('are false without a window', () => {
    expect(matchesMenuLayout(undefined)).toBe(false);
  });
});
