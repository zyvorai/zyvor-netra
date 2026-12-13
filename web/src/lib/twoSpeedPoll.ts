// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

type Loader = () => unknown;

// twoSpeedPoll runs `fast` and `slow` once now, then `fast` every fastMs and
// `slow` every slowMs. A page uses it when one of its calls is much heavier than
// the rest (Health reads the full /api/v1/agents list, megabytes on a busy
// cluster, only for rows that change slowly), so the light calls stay live
// without re-downloading the heavy one every few seconds. A loader that throws
// or rejects is swallowed here: it must report its own error, and one failure
// must not stop the other loader or leave an unhandled rejection. Returns the
// function that stops both.
export function twoSpeedPoll(fast: Loader, slow: Loader, fastMs: number, slowMs: number): () => void {
  const run = (f: Loader) => {
    try {
      const r = f();
      if (r && typeof (r as Promise<unknown>).catch === 'function') (r as Promise<unknown>).catch(() => undefined);
    } catch {
      /* the loader reports its own error */
    }
  };
  run(fast);
  run(slow);
  const a = setInterval(() => run(fast), fastMs);
  const b = setInterval(() => run(slow), slowMs);
  return () => {
    clearInterval(a);
    clearInterval(b);
  };
}
