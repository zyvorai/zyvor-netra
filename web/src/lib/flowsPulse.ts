// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { HUBBLE_OFF_MESSAGE } from '../api';

type Summary = { total?: number; verdicts?: Record<string, number> } | undefined;

export type FlowsPulse = {
  /** Hubble is switched off on purpose: a state, not a failure. */
  hubbleOff: boolean;
  headline?: string;
  /** What the status chip shows as an error; never set while Hubble is simply off. */
  error?: string;
  /** Whether the live chip is shown: there is nothing to poll while Hubble is off. */
  live: boolean;
};

/** The headline, error and live chip for the Flows page from its summary load. */
export function flowsPulse(summary: Summary, summaryError: string): FlowsPulse {
  const hubbleOff = summaryError.includes(HUBBLE_OFF_MESSAGE);
  if (hubbleOff) return { hubbleOff, headline: 'Hubble is off on this install.', live: false };
  const error = summaryError || undefined;
  if (!summary) return { hubbleOff, error, live: true };
  const dropped = summary.verdicts?.DROPPED ?? 0;
  const total = summary.total ?? 0;
  return { hubbleOff, error, live: true, headline: dropped ? `${dropped} of ${total} sampled flows dropped.` : `${total} flows sampled, none dropped.` };
}
