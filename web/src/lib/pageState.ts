// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Decision logic for the calm loading / warming / empty states. Pure, so it
// is unit-tested without a DOM.

export type LoadPhase = 'loading' | 'error' | 'ready';

/** loading until the first response lands; error only if nothing ever loaded. */
export function loadPhase(loaded: boolean, error?: string): LoadPhase {
  if (loaded) return 'ready';
  return error ? 'error' : 'loading';
}

export type Collecting = { collecting: boolean; warming: number; known: number };

/**
 * One flag per card: true = still warming/empty-for-lack-of-data, false = has
 * data, undefined = not yet known (ignored). The page is "collecting" when at
 * least two cards are known and at least half of them are warming, so a single
 * slow card never raises a page banner and a fully quiet page does.
 */
export function collectingState(flags: ReadonlyArray<boolean | undefined>): Collecting {
  const known = flags.filter((f) => f !== undefined).length;
  const warming = flags.filter((f) => f === true).length;
  return { collecting: known >= 2 && warming * 2 >= known, warming, known };
}

/** Plain-language banner text; names how many cards are still filling. */
export function collectingMessage(c: Collecting, subject = 'This page'): string {
  if (!c.collecting) return '';
  return `${subject} is still collecting data — ${collectingDetail(c)}`;
}

/** The part of the message that follows the headline. */
export function collectingDetail(c: Collecting): string {
  return `${c.warming} of ${c.known} sections have nothing to show yet. They fill in on their own; no action needed.`;
}

export type EmptyCopy = { what: string; why: string; action?: string };

/** Joins the three empty-state parts, dropping blanks, for aria/title use. */
export function emptyText(c: EmptyCopy): string {
  return [c.what, c.why, c.action].filter((s) => s && s.trim()).join(' ');
}
