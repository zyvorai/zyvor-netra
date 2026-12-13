// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { HUBBLE_OFF_MESSAGE } from '../api';
import { flowsPulse } from './flowsPulse';

describe('flowsPulse', () => {
  it('shows no error and no live chip while Hubble is off', () => {
    const p = flowsPulse(undefined, `Error: ${HUBBLE_OFF_MESSAGE}`);
    expect(p.hubbleOff).toBe(true);
    expect(p.error).toBeUndefined();
    expect(p.live).toBe(false);
    expect(p.headline).toMatch(/Hubble is off/);
  });

  it('still reports a real failure, such as an unreachable Relay', () => {
    const p = flowsPulse(undefined, 'Error: Hubble Relay is not reachable from the controller.');
    expect(p.hubbleOff).toBe(false);
    expect(p.error).toMatch(/not reachable/);
    expect(p.live).toBe(true);
  });

  it('has no headline until a summary arrives', () => {
    expect(flowsPulse(undefined, '').headline).toBeUndefined();
  });

  it('says how many sampled flows were dropped, or none', () => {
    expect(flowsPulse({ total: 40, verdicts: { DROPPED: 3 } }, '').headline).toBe('3 of 40 sampled flows dropped.');
    expect(flowsPulse({ total: 12, verdicts: {} }, '').headline).toBe('12 flows sampled, none dropped.');
    expect(flowsPulse({}, '').headline).toBe('0 flows sampled, none dropped.');
  });
});
