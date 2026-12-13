// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { twoSpeedPoll } from './twoSpeedPoll';

describe('twoSpeedPoll', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('runs both loaders once at start, then the fast one often and the slow one rarely', () => {
    const fast = vi.fn();
    const slow = vi.fn();
    const stop = twoSpeedPoll(fast, slow, 5000, 30000);
    expect(fast).toHaveBeenCalledTimes(1);
    expect(slow).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(30000);
    expect(fast).toHaveBeenCalledTimes(1 + 6);
    expect(slow).toHaveBeenCalledTimes(1 + 1);
    stop();
  });

  it('stops both loaders when cancelled', () => {
    const fast = vi.fn();
    const slow = vi.fn();
    const stop = twoSpeedPoll(fast, slow, 1000, 2000);
    stop();
    vi.advanceTimersByTime(10000);
    expect(fast).toHaveBeenCalledTimes(1);
    expect(slow).toHaveBeenCalledTimes(1);
  });

  it('does not let a rejected loader stop the other or raise an unhandled rejection', async () => {
    const fast = vi.fn(() => Promise.reject(new Error('boom')));
    const slow = vi.fn();
    const stop = twoSpeedPoll(fast, slow, 1000, 3000);
    vi.advanceTimersByTime(3000);
    await Promise.resolve();
    expect(slow).toHaveBeenCalledTimes(2);
    expect(fast).toHaveBeenCalledTimes(4);
    stop();
  });
});
