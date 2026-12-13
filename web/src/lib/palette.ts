// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { NAV_ALIASES, navGroups, type NavLink } from './navGroups';

export type PaletteEntry = NavLink & { group: string; aliases?: string[] };

/** Every page reachable from the menu, flattened, with the menu group it lives under. */
export function paletteEntries(): PaletteEntry[] {
  const out: PaletteEntry[] = [];
  const seen = new Set<string>();
  for (const g of navGroups) {
    const add = (e: PaletteEntry) => {
      if (seen.has(e.page)) return; // a page listed under two menus (Surfaces) is one destination
      seen.add(e.page);
      out.push(e);
    };
    if (g.children) for (const c of g.children) add({ ...c, group: g.label, aliases: NAV_ALIASES[c.page] });
    else if (g.page) add({ page: g.page, label: g.label, blurb: '', group: g.label });
  }
  return out;
}

/** Pages whose label or id matches the query (label prefix first), then ones with a matching old name or alias, then ones whose description does. Empty query lists all. */
export function filterPages(query: string, entries: PaletteEntry[] = paletteEntries()): PaletteEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return entries;
  const score = (e: PaletteEntry): number => {
    const label = e.label.toLowerCase();
    const id = String(e.page).toLowerCase();
    if (label.startsWith(q) || id.startsWith(q)) return 0;
    if (label.includes(q) || id.includes(q)) return 1;
    const aliases = (e.aliases || []).map((a) => a.toLowerCase());
    if (aliases.some((a) => a.startsWith(q))) return 1;
    if (aliases.some((a) => a.includes(q))) return 2;
    if (e.group.toLowerCase().includes(q)) return 2;
    if (e.blurb.toLowerCase().includes(q)) return 3;
    return -1;
  };
  return entries
    .map((e, i) => ({ e, s: score(e), i }))
    .filter((x) => x.s >= 0)
    .sort((a, b) => a.s - b.s || a.i - b.i)
    .map((x) => x.e);
}

/** The menu label of a page ("Deny Leases"), for the browser tab title and the skip target. */
export function pageLabel(page: string): string {
  return paletteEntries().find((e) => e.page === page)?.label || 'Netra';
}

/** True for the keystroke that opens the palette: Ctrl/Cmd+K. */
export function isPaletteShortcut(e: { key: string; ctrlKey: boolean; metaKey: boolean; altKey: boolean }): boolean {
  return (e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k';
}

/** True when the key should focus the page's search box: "/" while nothing editable has focus. */
export function isSearchShortcut(e: { key: string; ctrlKey: boolean; metaKey: boolean; altKey: boolean }, target: { tagName?: string; isContentEditable?: boolean } | null): boolean {
  if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return false;
  const tag = (target?.tagName || '').toLowerCase();
  return !(tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable);
}
