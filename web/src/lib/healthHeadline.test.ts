import { describe, expect, it } from 'vitest';
import { healthHeadline } from './healthHeadline';

const base = { hasHealth: true, agentsKnown: true, agentCount: 3, anomalies: 0, score: 97 };
describe('healthHeadline', () => {
  it('does not say no agent is reporting when the agent list was never read', () => {
    expect(healthHeadline({ ...base, agentsKnown: false, agentCount: 0 })).not.toMatch(/No agent/);
  });
  it('says so once the list was read and is empty', () => {
    expect(healthHeadline({ ...base, agentCount: 0 })).toMatch(/No agent is reporting/);
  });
  it('reports signals and the score', () => {
    expect(healthHeadline({ ...base, anomalies: 2 })).toBe('2 health signals in the latest reports.');
    expect(healthHeadline(base)).toBe('Health 97/100 — TCP and DNS look normal.');
    expect(healthHeadline({ ...base, hasHealth: false })).toBeUndefined();
  });
});
