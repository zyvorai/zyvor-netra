/**
 * The editor text after POST /policies/apply. A server dry-run must leave the text alone: the
 * preflight receipt is bound to the exact bytes it was issued for, so replacing the editor with
 * the server's re-serialised object made the next real Apply fail with "does not match this exact
 * policy body". A real apply replaces it with what the cluster stored (the receipt is spent then).
 */
export function editorTextAfterApply(dry: boolean, current: string, response: unknown): string {
  return dry ? current : JSON.stringify(response, null, 2);
}
