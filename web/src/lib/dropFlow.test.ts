// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { dropFlowLabel } from './dropFlow';

describe('dropFlowLabel', () => {
  it('joins a full tuple', () => {
    expect(dropFlowLabel({ src: '10.0.0.1', srcPort: 1234, dst: '10.0.0.2', dstPort: 80 })).toBe('10.0.0.1:1234 → 10.0.0.2:80');
  });
  it('omits a missing port rather than printing a bare colon', () => {
    expect(dropFlowLabel({ src: '10.0.0.1', dst: '10.0.0.2', dstPort: 80 })).toBe('10.0.0.1 → 10.0.0.2:80');
  });
  it('labels a drop with no address by its reason and dropping function', () => {
    expect(dropFlowLabel({ reason: 'NOT_SPECIFIED', location: 'kauditd_send_queue' })).toBe('NOT_SPECIFIED @ kauditd_send_queue');
    expect(dropFlowLabel({ reason: 'NOT_SPECIFIED' })).toBe('NOT_SPECIFIED');
    expect(dropFlowLabel({})).toBe('drop');
  });
  it('marks the unknown side of a half-known tuple', () => {
    expect(dropFlowLabel({ src: '10.0.0.1', srcPort: 5 })).toBe('10.0.0.1:5 → unknown');
  });
});
