// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CONFIRM_EVENT, confirmAction, confirmHostMounted, phraseMatches, type ConfirmRequest } from './confirm';

describe('phraseMatches', () => {
  it('needs the exact name, ignoring surrounding whitespace', () => {
    expect(phraseMatches('prod/web', 'prod/web')).toBe(true);
    expect(phraseMatches('prod/web', '  prod/web ')).toBe(true);
    expect(phraseMatches('prod/web', 'prod/we')).toBe(false);
    expect(phraseMatches('prod/web', 'PROD/WEB')).toBe(false);
  });
  it('is always satisfied when no phrase is required', () => {
    expect(phraseMatches(undefined, '')).toBe(true);
  });
});

describe('confirmAction', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('hands the request to the mounted dialog and resolves with its answer', async () => {
    const target = new EventTarget();
    vi.stubGlobal('window', Object.assign(target, { confirm: () => false }));
    confirmHostMounted(1);
    target.addEventListener(CONFIRM_EVENT, (e) => (e as CustomEvent<ConfirmRequest>).detail.resolve(true));
    await expect(confirmAction({ title: 'Delete?', typed: 'x' })).resolves.toBe(true);
    confirmHostMounted(-1);
  });

  it('falls back to window.confirm when no dialog is mounted', async () => {
    const confirm = vi.fn().mockReturnValue(true);
    vi.stubGlobal('window', { confirm });
    await expect(confirmAction({ title: 'Delete?', body: 'Gone for good.' })).resolves.toBe(true);
    expect(confirm).toHaveBeenCalledWith('Delete?\n\nGone for good.');
  });
});
