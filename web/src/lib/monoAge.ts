// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// monoAgeLabels turns kernel monotonic-clock stamps (`lastSeenNs`, nanoseconds
// since the node booted) into something a reader can use. The stamp has no wall
// clock attached, so the rows are shown against the newest one in the same list:
// "latest", then "12s earlier", "2m earlier", "3d earlier". A missing, zero or
// non-numeric stamp is "—" and is ignored when finding the newest.
export function monoAgeLabels(stamps: unknown[]): string[] {
  const nums = stamps.map((s) => (typeof s === 'number' && Number.isFinite(s) && s > 0 ? s : 0));
  const newest = Math.max(0, ...nums);
  return nums.map((n) => {
    if (n === 0) return '—';
    const sec = Math.floor((newest - n) / 1e9);
    if (sec < 1) return 'latest';
    if (sec < 60) return `${sec}s earlier`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m earlier`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h earlier`;
    return `${Math.floor(sec / 86400)}d earlier`;
  });
}
