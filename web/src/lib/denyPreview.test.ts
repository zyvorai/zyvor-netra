import { describe, expect, it } from 'vitest';
import { previewMatches } from './denyPreview';

describe('previewMatches', () => {
  it('counts the live result even if the selector now says history', () => {
    expect(previewMatches({ hitCount: 7 }, null)).toEqual({ shown: 'live', hitCount: 7 });
  });
  it('counts the history denials', () => {
    expect(previewMatches(null, { result: { denials: [{}, {}] } })).toEqual({ shown: 'history', hitCount: 2 });
    expect(previewMatches(null, { result: { denials: null } })).toEqual({ shown: 'history', hitCount: 0 });
  });
  it('has nothing before the first run', () => {
    expect(previewMatches(null, null)).toEqual({ shown: null, hitCount: 0 });
  });
});
