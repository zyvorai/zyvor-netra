import { describe, it, expect } from 'vitest';
import { internalLink } from './safeLink';

describe('internalLink', () => {
  it('keeps hash and absolute-path links', () => {
    expect(internalLink('#page=drops')).toBe('#page=drops');
    expect(internalLink('/api/v1/x')).toBe('/api/v1/x');
  });
  it('drops protocol-relative, backslash and scheme links', () => {
    expect(internalLink('//evil.example/x')).toBeUndefined();
    expect(internalLink('/\\evil.example')).toBeUndefined();
    expect(internalLink('javascript:alert(1)')).toBeUndefined();
    expect(internalLink(undefined)).toBeUndefined();
  });
});
