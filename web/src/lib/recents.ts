// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export const RECENTS_KEY = 'netra-palette-recent';
export const RECENTS_MAX = 6;

/** Put `id` at the front, drop an earlier copy, keep at most `max`. */
export function pushRecent(list: string[], id: string, max = RECENTS_MAX): string[] {
  return [id, ...list.filter((x) => x !== id)].slice(0, max);
}

/** Read a stored recent list defensively: anything that is not a JSON array of strings is an empty list. Ids not in `known` (a page that was renamed away) are dropped. */
export function parseRecents(raw: string | null | undefined, known?: Set<string>): string[] {
  if (!raw) return [];
  try {
    const v: unknown = JSON.parse(raw);
    if (!Array.isArray(v)) return [];
    const out = v.filter((x): x is string => typeof x === 'string' && (!known || known.has(x)));
    return [...new Set(out)].slice(0, RECENTS_MAX);
  } catch {
    return [];
  }
}
