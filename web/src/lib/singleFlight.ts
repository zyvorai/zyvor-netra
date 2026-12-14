/** Wraps a poll so a tick that fires while the previous request is still running is skipped, not stacked. */
export function singleFlight<T>(fn: () => Promise<T>): () => Promise<T | undefined> {
  let busy = false;
  return async () => {
    if (busy) return undefined;
    busy = true;
    try {
      return await fn();
    } finally {
      busy = false;
    }
  };
}

/** Poll delay after `failures` errors in a row: doubled each time, capped at one minute (never below the base). */
export function pollDelay(base: number, failures: number): number {
  const cap = Math.max(base, 60000);
  return Math.min(cap, base * 2 ** Math.min(Math.max(failures, 0), 10));
}
