// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** Says where a started capture listens, so an empty result is not read as "no such traffic". */
export function captureScope(started: { node?: string; interfaces?: string[] }[]): string {
  const parts = started.filter((s) => s.interfaces?.length).map((s) => `${s.node} (${s.interfaces!.join(', ')})`);
  if (!parts.length) return '';
  return `Listening on ${parts.join('; ')}. Traffic that does not cross these interfaces, such as between two pods on one node, is not recorded.`;
}

/**
 * The port and duration boxes of a capture. A value that cannot be read is refused rather than dropped:
 * an ignored port widens the capture to every port, and an ignored duration runs for the default time.
 */
export function captureLimits(port: string, duration: string): { port?: number; durationSeconds?: number } {
  const out: { port?: number; durationSeconds?: number } = {};
  const p = port.trim();
  if (p) {
    const n = Number(p);
    if (!/^\d+$/.test(p) || n < 1 || n > 65535) throw new Error('Port must be a number from 1 to 65535.');
    out.port = n;
  }
  const d = duration.trim();
  if (d) {
    const m = /^(\d+)([smh])$/.exec(d);
    if (!m || Number(m[1]) === 0) throw new Error('Duration must be a number followed by s, m or h, for example 60s.');
    out.durationSeconds = Number(m[1]) * { s: 1, m: 60, h: 3600 }[m[2] as 's' | 'm' | 'h'];
  }
  return out;
}
