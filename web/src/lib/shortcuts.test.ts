// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { paletteEntries } from './palette';
import { GO_KEYS, isTypingTarget, SEQUENCE_TIMEOUT_MS, SHORTCUT_ROWS, stepSequence } from './shortcuts';

const key = (k: string, mods: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean }> = {}) => ({ key: k, ctrlKey: false, metaKey: false, altKey: false, ...mods });

describe('shortcuts', () => {
  it('only targets real pages with unique letters', () => {
    const pages = new Set<string>(paletteEntries().map((e) => e.page));
    for (const g of GO_KEYS) expect(pages.has(g.page)).toBe(true);
    expect(new Set(GO_KEYS.map((g) => g.key)).size).toBe(GO_KEYS.length);
    expect(GO_KEYS.some((g) => g.key === 'g')).toBe(false);
    expect(SHORTCUT_ROWS.length).toBeGreaterThan(GO_KEYS.length);
  });
  it('g then a letter goes there', () => {
    const a = stepSequence({ pendingAt: null }, key('g'), 1000, false);
    expect(a.action).toBeNull();
    const b = stepSequence(a.state, key('h'), 1500, false);
    expect(b.action).toEqual({ type: 'go', page: 'health' });
    expect(b.state.pendingAt).toBeNull();
  });
  it('expires, cancels on unknown keys, and a bare letter does nothing', () => {
    const a = stepSequence({ pendingAt: null }, key('g'), 0, false);
    expect(stepSequence(a.state, key('h'), SEQUENCE_TIMEOUT_MS + 1, false).action).toBeNull();
    expect(stepSequence(a.state, key('z'), 10, false).action).toBeNull();
    expect(stepSequence({ pendingAt: null }, key('h'), 10, false).action).toBeNull();
  });
  it('ignores typing targets and modifiers; ? opens help', () => {
    expect(stepSequence({ pendingAt: null }, key('g'), 0, true).state.pendingAt).toBeNull();
    expect(stepSequence({ pendingAt: 0 }, key('h'), 10, true).action).toBeNull();
    expect(stepSequence({ pendingAt: 0 }, key('h', { metaKey: true }), 10, false).action).toBeNull();
    expect(stepSequence({ pendingAt: null }, key('?'), 0, false).action).toEqual({ type: 'help' });
    expect(stepSequence({ pendingAt: null }, key('?'), 0, true).action).toBeNull();
  });
  it('detects typing targets', () => {
    expect(isTypingTarget({ tagName: 'INPUT' })).toBe(true);
    expect(isTypingTarget({ tagName: 'DIV', isContentEditable: true })).toBe(true);
    expect(isTypingTarget({ tagName: 'DIV', getAttribute: () => 'combobox' })).toBe(true);
    expect(isTypingTarget({ tagName: 'BUTTON' })).toBe(false);
    expect(isTypingTarget(null)).toBe(false);
  });
});
