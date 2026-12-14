// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export type SnapshotState<T> = { path?: string; data?: T; error?: string; updatedAt?: string; loading: boolean };

/** What to show for `path`: state fetched for a different path is stale, so it is hidden and the view is loading. */
export function viewSnapshot<T>(state: SnapshotState<T>, path: string): Omit<SnapshotState<T>, 'path'> {
  if (state.path !== undefined && state.path !== path) return { loading: true };
  const { path: _p, ...rest } = state;
  return rest;
}
