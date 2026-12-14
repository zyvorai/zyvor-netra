// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { collectingMessage, collectingState, emptyText, loadPhase } from './pageState';

describe('loadPhase', () => {
  it('is loading until the first response, error only if nothing loaded', () => {
    expect(loadPhase(false)).toBe('loading');
    expect(loadPhase(false, '')).toBe('loading');
    expect(loadPhase(false, 'boom')).toBe('error');
    expect(loadPhase(true, 'boom')).toBe('ready');
    expect(loadPhase(true)).toBe('ready');
  });
});

describe('collectingState', () => {
  it('ignores unknown cards and needs two known ones', () => {
    expect(collectingState([]).collecting).toBe(false);
    expect(collectingState([true, undefined, undefined]).collecting).toBe(false);
    expect(collectingState([true, true]).collecting).toBe(true);
  });
  it('fires at half warming, not below', () => {
    expect(collectingState([true, false]).collecting).toBe(true);
    expect(collectingState([true, false, false]).collecting).toBe(false);
    expect(collectingState([true, true, false, false, undefined])).toEqual({ collecting: true, warming: 2, known: 4 });
  });
});

describe('collectingMessage', () => {
  it('is empty when not collecting and counts sections otherwise', () => {
    expect(collectingMessage({ collecting: false, warming: 0, known: 3 })).toBe('');
    expect(collectingMessage({ collecting: true, warming: 3, known: 4 }, 'L7')).toContain('L7 is still collecting data');
    expect(collectingMessage({ collecting: true, warming: 3, known: 4 })).toContain('3 of 4 sections');
  });
});

describe('emptyText', () => {
  it('drops blank parts', () => {
    expect(emptyText({ what: 'A.', why: 'B.', action: ' ' })).toBe('A. B.');
    expect(emptyText({ what: 'A.', why: 'B.', action: 'C.' })).toBe('A. B. C.');
  });
});
