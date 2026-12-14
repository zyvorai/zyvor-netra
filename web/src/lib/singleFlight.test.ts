import { describe, expect, it } from 'vitest';
import { singleFlight, pollDelay } from './singleFlight';

describe('singleFlight', () => {
  it('skips a call while the previous one is still running', async () => {
    let release!: () => void;
    let calls = 0;
    const run = singleFlight(() => { calls++; return new Promise<void>((r) => { release = r; }); });
    void run();
    void run();
    expect(calls).toBe(1);
    release();
    await Promise.resolve(); await Promise.resolve();
    void run();
    expect(calls).toBe(2);
  });

  it('runs again after a rejection', async () => {
    let calls = 0;
    const run = singleFlight(() => { calls++; return Promise.reject(new Error('x')); });
    await run().catch(() => undefined);
    await run().catch(() => undefined);
    expect(calls).toBe(2);
  });
});

describe('pollDelay', () => {
  it('keeps the base delay without failures and doubles up to a cap', () => {
    expect(pollDelay(10000, 0)).toBe(10000);
    expect(pollDelay(10000, 1)).toBe(20000);
    expect(pollDelay(10000, 2)).toBe(40000);
    expect(pollDelay(10000, 20)).toBe(60000);
  });
  it('never goes below the base for a base above the cap', () => {
    expect(pollDelay(90000, 3)).toBe(90000);
  });
});
