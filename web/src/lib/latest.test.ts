import { describe, it, expect } from 'vitest';
import { latestTicket } from './latest';

describe('latestTicket', () => {
  it('only the newest request is current', () => {
    const next = latestTicket();
    const a = next();
    const b = next();
    expect(a()).toBe(false);
    expect(b()).toBe(true);
  });
});
