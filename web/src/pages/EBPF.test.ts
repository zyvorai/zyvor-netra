// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { ApiError } from '../api';
import { breakGlassHeaderOk, breakGlassPrompt, breakGlassReasonOk } from './EBPF';

const refusal = (status: number, body: Record<string, unknown>) => new ApiError(status, String(body.error || ''), body);

describe('breakGlassPrompt', () => {
  it('offers the prompt when a waivable rail refused enforcement', () => {
    const e = refusal(422, {
      code: 'lease_rail_catch_all',
      breakGlassRequired: true,
      error: 'enforcement not started: catch-all deny needs a break-glass confirm; to proceed anyway, resend the request with "breakGlass" set to a justification of 8 to 200 characters',
    });
    expect(breakGlassPrompt(e)).toBe('catch-all deny needs a break-glass confirm');
  });
  it('does not offer it for the breadth rail, which cannot be waived', () => {
    const e = refusal(422, { code: 'lease_rail_max_breadth', breakGlassRequired: false, error: 'enforcement not started: active IPv4 lease breadth would be 512 addresses; the limit is 256' });
    expect(breakGlassPrompt(e)).toBeNull();
  });
  it('ignores other statuses, plain errors and non-API errors', () => {
    expect(breakGlassPrompt(refusal(500, { breakGlassRequired: true, error: 'x' }))).toBeNull();
    expect(breakGlassPrompt(new ApiError(422, 'bad lease'))).toBeNull();
    expect(breakGlassPrompt(new Error('boom'))).toBeNull();
    expect(breakGlassPrompt(undefined)).toBeNull();
  });
});

describe('breakGlassReasonOk', () => {
  it('accepts 8 to 200 characters after trimming', () => {
    expect(breakGlassReasonOk('1234567')).toBe(false);
    expect(breakGlassReasonOk('   1234567   ')).toBe(false);
    expect(breakGlassReasonOk('12345678')).toBe(true);
    expect(breakGlassReasonOk('x'.repeat(200))).toBe(true);
    expect(breakGlassReasonOk('x'.repeat(201))).toBe(false);
  });
});

describe('a refused rule add', () => {
  it('shows the refusal without the API hint', () => {
    const e = refusal(422, {
      breakGlassRequired: true,
      error: 'enforcement is running, rule not added: catch-all deny needs a break-glass confirm; to add it anyway, resend with the X-Netra-Break-Glass header set to a justification of 8 to 200 characters, or switch to observe first',
    });
    expect(breakGlassPrompt(e)).toBe('enforcement is running, rule not added: catch-all deny needs a break-glass confirm');
  });
  it('accepts only a justification a header can carry', () => {
    expect(breakGlassHeaderOk('INC-4411 isolating the subnet')).toBe(true);
    expect(breakGlassHeaderOk('short')).toBe(false);
    expect(breakGlassHeaderOk('INC-4411 \u2014 isolating')).toBe(false);
    expect(breakGlassHeaderOk('isoliert f\u00fcr INC-4411')).toBe(false);
  });
});
