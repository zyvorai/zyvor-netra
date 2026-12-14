import { describe, expect, it } from 'vitest';
import { editorTextAfterApply } from './policyEditor';

describe('editorTextAfterApply', () => {
  const typed = '{"metadata":{"name":"a"}}';
  const server = '{\n  "metadata": {"name":"a","resourceVersion":"9"}\n}';
  it('keeps the exact bytes a preflight receipt was issued for after a server dry-run', () => {
    expect(editorTextAfterApply(true, typed, server)).toBe(typed);
  });
  it('shows what the server stored after a real apply', () => {
    expect(editorTextAfterApply(false, typed, { metadata: { name: 'a' } })).toBe(JSON.stringify({ metadata: { name: 'a' } }, null, 2));
  });
});
