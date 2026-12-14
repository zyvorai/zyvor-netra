/**
 * Health page headline. "No agent is reporting" is only true once the agent list has actually been
 * read: if /api/v1/agents failed (it is the heavy call, polled separately), the list is merely
 * unknown, and the page used to say no agent was reporting while agents were fine.
 */
export function healthHeadline(o: { hasHealth: boolean; agentsKnown: boolean; agentCount: number; anomalies: number; score: number }): string | undefined {
  if (!o.hasHealth) return undefined;
  if (!o.agentsKnown) return o.anomalies ? `${o.anomalies} health signal${o.anomalies === 1 ? '' : 's'} in the latest reports.` : 'Agent list not loaded yet; health score shown from the latest summary.';
  if (o.agentCount === 0) return 'No agent is reporting, so health cannot be scored yet.';
  return o.anomalies ? `${o.anomalies} health signal${o.anomalies === 1 ? '' : 's'} in the latest reports.` : `Health ${o.score}/100 — TCP and DNS look normal.`;
}
