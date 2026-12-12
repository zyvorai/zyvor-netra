// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** A latency in microseconds as people read it: "850 µs", "12.4 ms", "1.2 s". Zero or missing gives "". */
export function formatLatencyUs(us: number | undefined): string {
  if (!us || !Number.isFinite(us) || us < 0) return '';
  if (us < 1000) return `${Math.round(us)} µs`;
  if (us < 1_000_000) {
    const ms = us / 1000;
    return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`;
  }
  const s = us / 1_000_000;
  return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
}

type LatencyRow = { avgConnectUs?: number; maxConnectUs?: number; avgDnsUs?: number; maxDnsUs?: number };

/**
 * The connect and DNS timings of an Experience row, side by side: "connect 12 ms (max 40 ms)", "dns 45 ms
 * (max 180 ms)". A stage with no samples is left out rather than shown as zero. These are typical values
 * per connection and per lookup; they are not a per-request sum, because lookups are cached and shared.
 */
export function experienceLatencyParts(row: LatencyRow): string[] {
  const part = (label: string, avg?: number, max?: number) => {
    const a = formatLatencyUs(avg);
    if (!a) return '';
    const m = formatLatencyUs(max);
    return m && m !== a ? `${label} ${a} (max ${m})` : `${label} ${a}`;
  };
  return [part('connect', row.avgConnectUs, row.maxConnectUs), part('dns', row.avgDnsUs, row.maxDnsUs)].filter(Boolean);
}
