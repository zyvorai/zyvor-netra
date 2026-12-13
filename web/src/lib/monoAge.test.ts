// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { monoAgeLabels } from './monoAge';

const S = 1e9;

describe('monoAgeLabels', () => {
  it('marks the newest row and gives the others as time before it', () => {
    const base = 248_000 * S;
    expect(monoAgeLabels([base, base - 12 * S, base - 120 * S, base - 2 * 3600 * S])).toEqual([
      'latest',
      '12s earlier',
      '2m earlier',
      '2h earlier',
    ]);
  });
  it('treats rows within a second of the newest as latest', () => {
    expect(monoAgeLabels([5 * S, 5 * S - 400_000_000])).toEqual(['latest', 'latest']);
  });
  it('shows a dash for a missing, zero or non-numeric stamp and ignores it when finding the newest', () => {
    expect(monoAgeLabels([0, 10 * S, undefined, null, 'x', 4 * S])).toEqual(['—', 'latest', '—', '—', '—', '6s earlier']);
  });
  it('is all dashes when nothing has a stamp, and empty for no rows', () => {
    expect(monoAgeLabels([0, undefined])).toEqual(['—', '—']);
    expect(monoAgeLabels([])).toEqual([]);
  });
  it('uses days for long gaps', () => {
    expect(monoAgeLabels([100 * 86400 * S, 97 * 86400 * S])).toEqual(['latest', '3d earlier']);
  });
});
