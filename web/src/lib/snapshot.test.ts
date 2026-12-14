// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { viewSnapshot } from './snapshot';

describe('viewSnapshot', () => {
  const held = { path: '/a', data: { n: 1 }, updatedAt: 't', loading: false };
  it('shows the data for the path it was fetched for', () => {
    expect(viewSnapshot(held, '/a').data).toEqual({ n: 1 });
  });
  it('drops the old path data and reports loading once the path changes', () => {
    const v = viewSnapshot(held, '/b');
    expect(v.data).toBeUndefined();
    expect(v.updatedAt).toBeUndefined();
    expect(v.error).toBeUndefined();
    expect(v.loading).toBe(true);
  });
});
