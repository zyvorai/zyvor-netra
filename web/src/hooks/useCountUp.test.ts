import { describe, expect, it } from 'vitest';
import { countUpStart } from './useCountUp';

describe('countUpStart', () => {
  it('starts from what is on screen, so a retarget mid-animation does not jump', () => {
    expect(countUpStart(50, 100)).toBe(50);
  });
  it('still animates back to the last finished value after an interrupted run', () => {
    expect(countUpStart(50, 0)).toBe(50);
  });
  it('does nothing once the screen shows the target', () => {
    expect(countUpStart(7, 7)).toBeNull();
  });
  it('shows the first real value after a loading zero without counting up', () => {
    expect(countUpStart(0, 17)).toBeNull();
  });
  it('ticks straight to a target within 2% instead of rolling the digits', () => {
    expect(countUpStart(1000, 1010)).toBeNull();
    expect(countUpStart(1000, 1100)).toBe(1000);
  });
});
