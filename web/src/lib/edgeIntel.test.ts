import { describe, expect, it } from 'vitest';
import { hasEdgeIntel } from './edgeIntel';

describe('hasEdgeIntel', () => {
  it('is false for the empty object the controller always sends', () => {
    expect(hasEdgeIntel({})).toBe(false);
    expect(hasEdgeIntel(undefined)).toBe(false);
    expect(hasEdgeIntel({ handshake: [], rtt: [], counts: {} })).toBe(false);
    expect(hasEdgeIntel({ counts: { syn: 0, rst: 0 } })).toBe(false);
  });
  it('is true once any bucket or counter has data', () => {
    expect(hasEdgeIntel({ handshake: [{ count: 3, totalNs: 9, maxNs: 4 }] })).toBe(true);
    expect(hasEdgeIntel({ counts: { rst: 2 } })).toBe(true);
  });
});
