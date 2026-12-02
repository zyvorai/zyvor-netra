// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { noAgentsReporting } from './agentsBanner';

describe('noAgentsReporting', () => {
  it('is true only when the controller reported zero agents', () => {
    expect(noAgentsReporting({ agentCount: 0 })).toBe(true);
    expect(noAgentsReporting({ nodes: [] })).toBe(true);
  });
  it('is false while unknown, and when any agent reports', () => {
    expect(noAgentsReporting(undefined)).toBe(false);
    expect(noAgentsReporting(null)).toBe(false);
    expect(noAgentsReporting({})).toBe(false);
    expect(noAgentsReporting({ agentCount: 2 })).toBe(false);
    expect(noAgentsReporting({ nodes: [{}] })).toBe(false);
  });
});
