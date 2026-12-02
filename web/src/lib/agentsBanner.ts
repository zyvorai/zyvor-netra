// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** What /api/v1/fleet says about agents; only the count matters here. */
export type FleetCount = { agentCount?: number; nodes?: unknown[] };

/**
 * The first-run banner shows only once the controller has answered and said zero agents report.
 * While loading, or when the fleet call failed, saying "no agents" would be a guess.
 */
export function noAgentsReporting(f: FleetCount | undefined | null): boolean {
  if (!f) return false;
  const n = typeof f.agentCount === 'number' ? f.agentCount : Array.isArray(f.nodes) ? f.nodes.length : undefined;
  return n === 0;
}
