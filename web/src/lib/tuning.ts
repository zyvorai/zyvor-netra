// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/tuning (internal/tuning.Report) and the small pure helpers the page uses.
export type Evidence = { name: string; delta?: number; perSecond?: number; value?: string; scope: string };
export type Stage = { id: string; label: string; status: 'drops' | 'ok' | 'warming' | 'unknown'; drops: number; perSecond: number; trend?: number[]; counters?: Evidence[] };
export type Gauge = { id: string; label: string; stage: string; used: number; limit: number; percent: number; known: boolean; scope: string };
export type Suggestion = {
  id: string; rank: number; severity: 'critical' | 'warning'; stage: string; title: string; kind: string;
  tunable?: string; current: string; suggested?: string; direction?: 'increase' | 'decrease';
  evidence: Evidence[]; why: string; tradeoff: string; scope: string;
  commands: { apply?: string; persist?: string; verify?: string; undo?: string };
};
export type NotTunable = { stage: string; title: string; why: string; evidence: Evidence[] };
export type TuningNode = {
  node: string; warming: boolean; windowSeconds: number; netns: string; processScope: string;
  stages: Stage[]; gauges: Gauge[]; suggestions: Suggestion[]; notTunable: NotTunable[]; unknown: string[];
};
export type TuningReport = { nodes: TuningNode[]; limitations: string[] };

export type StageState = { tone: 'bad' | 'warn' | 'ok' | 'none'; mark: string; text: string };

/** How a stage reads: always a mark and words, never colour alone. */
export function stageState(s: Stage, n: TuningNode): StageState {
  const mine = n.suggestions.filter((x) => x.stage === s.id);
  if (mine.some((x) => x.severity === 'critical')) return { tone: 'bad', mark: '!', text: s.drops ? `${rate(s.perSecond)} lost` : 'at its limit' };
  if (s.status === 'drops') return { tone: 'warn', mark: '▲', text: `${rate(s.perSecond)} lost` };
  if (mine.length) return { tone: 'warn', mark: '▲', text: 'near a limit' };
  if (s.status === 'warming') return { tone: 'none', mark: '…', text: 'warming up' };
  if (s.status === 'ok') return { tone: 'ok', mark: '✓', text: 'no loss' };
  // A stage with no drop counter of its own is described by its gauges.
  if (n.gauges.some((g) => g.stage === s.id && g.known)) return { tone: 'ok', mark: '✓', text: 'within limits' };
  return { tone: 'none', mark: '?', text: 'unknown' };
}

export function rate(v: number): string {
  if (!v) return '0/s';
  if (v < 0.1) return '<0.1/s';
  return `${v >= 100 ? Math.round(v).toLocaleString('en-US') : v.toFixed(1)}/s`;
}

export function gaugeTone(g: Gauge): 'bad' | 'warn' | 'ok' | 'none' {
  if (!g.known) return 'none';
  if (g.percent >= 90) return 'bad';
  return g.percent >= (g.id === 'ports' ? 70 : 80) ? 'warn' : 'ok';
}

export function evidenceText(e: Evidence): string {
  return e.value !== undefined && e.value !== '' ? `${e.name} = ${e.value}` : `${e.name} +${(e.delta || 0).toLocaleString('en-US')} (${rate(e.perSecond || 0)})`;
}

/** Without the host PID namespace the open-file and namespace checks read unknown. */
export function needsHostPID(n: TuningNode): boolean {
  return n.processScope !== 'host';
}
