// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** One thing the command palette can open or run. */
export type RankItem = { id: string; label: string; group: string; keywords?: string[]; blurb?: string };

/** How well `query` matches `text`: higher is better, -1 is no match. A substring beats a scattered subsequence; a prefix or word start beats a mid-word hit. One-letter queries only match as a substring. */
export function fuzzyScore(query: string, text: string): number {
  const q = query.trim().toLowerCase();
  const t = text.toLowerCase();
  if (!q) return 0;
  const at = t.indexOf(q);
  if (at >= 0) {
    const wordStart = at === 0 || /[\s\-_/]/.test(t[at - 1]);
    return 100 - Math.min(at, 40) + (at === 0 ? 40 : wordStart ? 20 : 0);
  }
  if (q.length < 2) return -1;
  let ti = 0;
  let run = 0;
  let score = 40;
  for (const ch of q) {
    const found = t.indexOf(ch, ti);
    if (found < 0) return -1;
    if (found === ti) {
      run++;
      score += run * 2;
    } else {
      run = 0;
      score -= Math.min(found - ti, 6);
    }
    ti = found + 1;
  }
  return Math.max(score, 1);
}

/** Rank items for a query. An empty query lists recently used ids first (most recent first), then the rest in their given order. A query orders by match quality, with a small bonus for recent ids so ties go to what you use. */
export function rankItems<T extends RankItem>(items: T[], query: string, recents: string[] = []): T[] {
  const q = query.trim();
  const recentIndex = (id: string) => recents.indexOf(id);
  if (!q) {
    const rec = recents.map((id) => items.find((i) => i.id === id)).filter((i): i is T => !!i);
    const recSet = new Set(rec.map((i) => i.id));
    return [...rec, ...items.filter((i) => !recSet.has(i.id))];
  }
  const scored: { item: T; s: number; i: number }[] = [];
  items.forEach((item, i) => {
    const parts = [
      fuzzyScore(q, item.label) * 2,
      fuzzyScore(q, item.id) * 1.8,
      ...(item.keywords || []).map((k) => fuzzyScore(q, k) * 1.5),
      fuzzyScore(q, item.group) * 0.5,
    ];
    // The blurb is prose: only an exact substring counts, never a scattered subsequence.
    if (item.blurb && item.blurb.toLowerCase().includes(q.toLowerCase())) parts.push(30);
    const best = Math.max(...parts);
    if (best <= 0) return;
    const r = recentIndex(item.id);
    scored.push({ item, s: best + (r >= 0 ? 12 - Math.min(r, 6) : 0), i });
  });
  return scored.sort((a, b) => b.s - a.s || a.i - b.i).map((x) => x.item);
}
