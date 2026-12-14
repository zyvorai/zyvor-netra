import { describe, expect, it } from 'vitest';
import { runOnce, runOnceSafe } from './runOnce';

describe('runOnce', () => {
  it('ignores a second call while the first is still running', async () => {
    const flag = { current: false };
    let calls = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const first = runOnce(flag, async () => { calls++; await gate; });
    const second = await runOnce(flag, async () => { calls++; });
    expect(second).toBe(false);
    release();
    expect(await first).toBe(true);
    expect(calls).toBe(1);
  });
  it('can run again once the first finished, even if it threw', async () => {
    const flag = { current: false };
    await expect(runOnce(flag, async () => { throw new Error('x'); })).rejects.toThrow('x');
    expect(await runOnce(flag, async () => {})).toBe(true);
  });
  it('reports busy changes', async () => {
    const seen: boolean[] = [];
    await runOnce({ current: false }, async () => {}, (b) => seen.push(b));
    expect(seen).toEqual([true, false]);
  });
});

describe('runOnceSafe', () => {
  it('hands a failure to onError instead of rejecting', async () => {
    const errs: unknown[] = [];
    await runOnceSafe({ current: false }, async () => { throw new Error('boom'); }, (e) => errs.push(e));
    expect(String(errs[0])).toContain('boom');
  });
});
