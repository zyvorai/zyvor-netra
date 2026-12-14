// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import type { Page } from './navGroups';

/** `g` then one of these letters jumps to a section. Kept short on purpose; the shortcuts sheet is built from this table. */
export const GO_KEYS: { key: string; page: Page; label: string }[] = [
  { key: 'o', page: 'overview', label: 'Overview' },
  { key: 'c', page: 'connections', label: 'Connections' },
  { key: 'w', page: 'workloads', label: 'Workloads' },
  { key: 'f', page: 'flow-observe', label: 'Flows' },
  { key: 'h', page: 'health', label: 'Health' },
  { key: 'd', page: 'drops', label: 'Drops' },
  { key: 't', page: 'topology', label: 'Topology' },
  { key: 'm', page: 'metrics', label: 'Metrics' },
  { key: 'i', page: 'incidents', label: 'Incidents' },
  { key: 's', page: 'security-review', label: 'Security Review' },
  { key: 'a', page: 'audit', label: 'Audit' },
];

/** Single-key and chord shortcuts, for the sheet. */
export const SHORTCUT_ROWS: { keys: string; what: string }[] = [
  { keys: 'Ctrl/⌘ K', what: 'Open the command palette' },
  { keys: '/', what: 'Focus the page’s search or filter box' },
  { keys: '?', what: 'Show this sheet' },
  { keys: 'Esc', what: 'Close a dialog or menu' },
  ...GO_KEYS.map((g) => ({ keys: `g ${g.key}`, what: `Go to ${g.label}` })),
];

export const SEQUENCE_TIMEOUT_MS = 1200;

export type SeqState = { pendingAt: number | null };
export type SeqAction = { type: 'go'; page: Page } | { type: 'help' } | null;
type KeyLike = { key: string; ctrlKey: boolean; metaKey: boolean; altKey: boolean };

/** True when the key goes to a control the user is typing into, so a shortcut must stay out of the way. */
export function isTypingTarget(target: { tagName?: string; isContentEditable?: boolean; getAttribute?: (n: string) => string | null } | null): boolean {
  if (!target) return false;
  const tag = (target.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable) return true;
  const role = target.getAttribute?.('role');
  return role === 'textbox' || role === 'combobox' || role === 'searchbox';
}

/** Advance the "g then letter" machine by one keystroke. Pure: pass the clock in. A modifier, a typing target, an unknown letter or an expired prefix cancels the chord. */
export function stepSequence(state: SeqState, e: KeyLike, now: number, typing: boolean): { state: SeqState; action: SeqAction } {
  const idle: SeqState = { pendingAt: null };
  if (typing || e.ctrlKey || e.metaKey || e.altKey) return { state: idle, action: null };
  if (e.key === '?') return { state: idle, action: { type: 'help' } };
  const live = state.pendingAt !== null && now - state.pendingAt <= SEQUENCE_TIMEOUT_MS;
  if (live) {
    const hit = GO_KEYS.find((g) => g.key === e.key.toLowerCase());
    return { state: idle, action: hit ? { type: 'go', page: hit.page } : null };
  }
  if (e.key === 'g') return { state: { pendingAt: now }, action: null };
  return { state: idle, action: null };
}
