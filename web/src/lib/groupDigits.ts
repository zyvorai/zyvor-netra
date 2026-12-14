import { count } from '../components/kit/format';

// A standalone run of 4+ digits. Skipped when glued to a word character, '.', ',', ':', '-', '/', '#' or '%'-style
// context on either side: decimals (12345.6), IPs, versions, ids (abc12345), hex, dates, times and ports (:8080).
const RUN = /(?<![\w.,:\-/#])\d{4,}(?![\w\-/]|[.,:]\d)/g;

/**
 * Display-only: groups standalone integers of 4+ digits inside server-written prose
 * (432950 -> 432,950), in the same style as count(). The server text itself is never changed.
 */
export function groupDigits(text: unknown): string {
  const s = text == null ? '' : String(text);
  return s.replace(RUN, (m) => count(m));
}
