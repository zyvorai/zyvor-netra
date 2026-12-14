/**
 * Runs a state-changing action unless one guarded by the same flag is already running, so a
 * double click cannot submit twice (a second apply with a one-shot receipt, for instance, fails
 * and its error then hides the first one's success). `onBusy` lets a page disable its buttons.
 * Returns false when the call was ignored. A rejection from `fn` is not caught here.
 */
export async function runOnce(flag: { current: boolean }, fn: () => Promise<unknown>, onBusy?: (busy: boolean) => void): Promise<boolean> {
  if (flag.current) return false;
  flag.current = true;
  onBusy?.(true);
  try {
    await fn();
  } finally {
    flag.current = false;
    onBusy?.(false);
  }
  return true;
}

/** Same as runOnce, but a rejection is handed to `onError` instead of becoming an unhandled promise rejection. */
export async function runOnceSafe(flag: { current: boolean }, fn: () => Promise<unknown>, onError: (e: unknown) => void, onBusy?: (busy: boolean) => void): Promise<boolean> {
  try {
    return await runOnce(flag, fn, onBusy);
  } catch (e) {
    onError(e);
    return true;
  }
}
