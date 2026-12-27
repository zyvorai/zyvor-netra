import { describe, expect, it } from 'vitest';
import { allFindings, explainHeadline, headline, type ExplainReport, type NetDiagNode, type NetDiagReport } from './netdiag';

const node = (over: Partial<NetDiagNode> = {}): NetDiagNode => ({ node: 'n', warming: false, windowSeconds: 300, findings: [], unknown: [], ...over });
const report = (over: Partial<NetDiagReport> = {}): NetDiagReport => ({ nodes: [node()], cluster: [], clusterUnknown: [], limitations: [], ...over });
const finding = { id: 'x', severity: 'warning' as const, area: 'tcp', title: 't', evidence: [], hint: 'h', commands: {} };

describe('netdiag helpers', () => {
  it('counts cluster and node findings', () => {
    const r = report({ cluster: [finding], nodes: [node({ findings: [finding] })] });
    expect(allFindings(r)).toHaveLength(2);
    expect(headline(r)).toBe('2 findings.');
  });
  it('does not call unread or warming nodes healthy', () => {
    expect(headline(report({ nodes: [] }))).toMatch(/No node/);
    expect(headline(report({ nodes: [node({ warming: true })] }))).toMatch(/Warming/);
    expect(headline(report({ nodes: [node({ unknown: ['softnet_stat'] })] }))).toMatch(/could be read/);
    expect(headline(report())).toMatch(/No network problem/);
  });
});

describe('explainHeadline', () => {
  const report = (over: Partial<ExplainReport> = {}): ExplainReport => ({ windowSeconds: 300, explanations: [], notChecked: [], limitations: [], rewriteAvailable: false, ...over });
  it('does not call an unchecked network healthy', () => {
    expect(explainHeadline(report({ notChecked: ['n1: stale'] }))).toBe('No fault to explain in what could be read.');
    expect(explainHeadline(report())).toBe('No fault found by these checks.');
  });
});
