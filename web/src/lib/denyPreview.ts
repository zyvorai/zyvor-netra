/**
 * Which preview the page is showing and how many matches it has. This follows the result that
 * was fetched, not the Path selector: switching the selector without running again used to count
 * the other (empty) result, so the headline read "No retained or live matches" above live hits.
 */
export function previewMatches(
  live: { hitCount?: number } | null | undefined,
  history: { result?: { denials?: unknown[] | null } } | null | undefined,
): { shown: 'live' | 'history' | null; hitCount: number } {
  if (live) return { shown: 'live', hitCount: live.hitCount ?? 0 };
  if (history) return { shown: 'history', hitCount: (history.result?.denials || []).length };
  return { shown: null, hitCount: 0 };
}
