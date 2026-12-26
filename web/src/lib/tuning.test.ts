import { describe, expect, it } from 'vitest';
import { evidenceText, needsHostPID, gaugeTone, rate, stageState, type Gauge, type Stage, type TuningNode } from './tuning';

const node = (over: Partial<TuningNode> = {}): TuningNode => ({ node: 'n', warming: false, windowSeconds: 300, netns: 'host', processScope: 'host', stages: [], gauges: [], suggestions: [], notTunable: [], unknown: [], ...over });
const stage = (over: Partial<Stage> = {}): Stage => ({ id: 'socket', label: 'Sockets', status: 'ok', drops: 0, perSecond: 0, ...over });
const gauge = (over: Partial<Gauge> = {}): Gauge => ({ id: 'conntrack', label: 'c', stage: 'app', used: 1, limit: 2, percent: 50, known: true, scope: 'host-wide', ...over });

describe('tuning helpers', () => {
  it('never reads an unread stage as healthy', () => {
    expect(stageState(stage({ status: 'unknown' }), node()).text).toBe('unknown');
    expect(stageState(stage({ id: 'app', status: 'unknown' }), node({ gauges: [gauge({ known: false })] })).text).toBe('unknown');
    expect(stageState(stage({ id: 'app', status: 'unknown' }), node({ gauges: [gauge()] })).text).toBe('within limits');
  });
  it('marks loss and unknown gauges with words', () => {
    expect(stageState(stage({ status: 'drops', drops: 30, perSecond: 0.1 }), node())).toEqual({ tone: 'warn', mark: '▲', text: '0.1/s lost' });
    expect(gaugeTone(gauge({ known: false }))).toBe('none');
    expect(gaugeTone(gauge({ id: 'ports', percent: 75 }))).toBe('warn');
    expect(gaugeTone(gauge({ percent: 95 }))).toBe('bad');
  });
  it('formats rates and evidence', () => {
    expect([rate(0), rate(0.01), rate(5), rate(1234)]).toEqual(['0/s', '<0.1/s', '5.0/s', '1,234/s']);
    expect(evidenceText({ name: 'nf_conntrack_max', value: '1000', scope: 'host-wide' })).toBe('nf_conntrack_max = 1000');
    expect(evidenceText({ name: 'x', delta: 1000, perSecond: 2, scope: 'host-wide' })).toBe('x +1,000 (2.0/s)');
  });
});

describe('needsHostPID', () => {
  it('asks for hostPID only when the process scan did not see the host', () => {
    expect(needsHostPID(node())).toBe(false);
    expect(needsHostPID(node({ processScope: 'agent-only' }))).toBe(true);
  });
});
