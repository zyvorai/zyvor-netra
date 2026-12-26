// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { afterEach, vi } from 'vitest';
import { ApiError, api, errorBody, errorMessage, friendlyError, HUBBLE_OFF_MESSAGE, openSession, rememberDays } from './api';

describe('errorMessage', () => {
  it('unwraps the controller {"error": …} envelope', () => {
    expect(errorMessage('{"error":"Get \\"https://k8s/api/v1/pods\\": no such host"}')).toBe('Get "https://k8s/api/v1/pods": no such host');
  });
  it('accepts a {"message": …} envelope', () => {
    expect(errorMessage('{"message":"nope"}')).toBe('nope');
  });
  it('leaves plain text and non-envelope JSON alone', () => {
    expect(errorMessage('Agent reports unavailable')).toBe('Agent reports unavailable');
    expect(errorMessage('{"code":7}')).toBe('{"code":7}');
    expect(errorMessage('{not json')).toBe('{not json');
  });
});

describe('friendlyError', () => {
  it('explains a missing cluster instead of printing the Go dial error', () => {
    const m = friendlyError(502, 'list pods: Get "https://kubernetes.default.svc:443/api/v1/pods?limit=500": dial tcp: lookup kubernetes.default.svc on 127.0.0.53:53: no such host');
    expect(m).toMatch(/cannot reach a Kubernetes cluster/);
    expect(m).not.toMatch(/dial tcp|127\.0\.0\.53|https:/);
  });
  it('says Hubble is off, not unreachable, when the controller reports it disabled', () => {
    const m = friendlyError(502, 'Hubble integration is disabled; Netra standalone eBPF remains available');
    expect(m).toBe(HUBBLE_OFF_MESSAGE);
    expect(m).not.toMatch(/not reachable/);
  });

  it('explains an unreachable Hubble Relay', () => {
    expect(friendlyError(502, 'rpc error: code = Unavailable desc = name resolver error: produced zero addresses')).toMatch(/Hubble Relay is not reachable/);
  });
  it('keeps the controller message for other gateway failures and strips an "Error:" prefix', () => {
    expect(friendlyError(502, 'Error: agent store busy')).toBe('agent store busy. The controller could not get an answer from the backend behind this page.');
    expect(friendlyError(504, '')).toMatch(/could not get an answer/);
  });
  it('passes a 409 reason through (the reason is the instruction)', () => {
    expect(friendlyError(409, 'Cilium integration is disabled; enable NETRA_CILIUM_ENABLED or Helm cilium.enabled')).toBe('Cilium integration is disabled; enable NETRA_CILIUM_ENABLED or Helm cilium.enabled');
    expect(friendlyError(409, '')).toMatch(/Refresh/);
  });
  it('never shows a bare status for unknown codes', () => {
    expect(friendlyError(500, '')).toBe('The controller answered 500.');
    expect(friendlyError(0, '')).toMatch(/Cannot reach the controller/);
  });
});

describe('api() failures', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('throws an ApiError whose String() has no "Error:" prefix and no JSON envelope', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"no agents"}', { status: 502, statusText: 'Bad Gateway' })));
    const err = (await api('/api/v1/x').catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(502);
    expect(err.detail).toBe('no agents');
    expect(String(err)).not.toMatch(/^Error:/);
    expect(String(err)).not.toContain('{');
  });

  it('turns a network failure into a plain sentence', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    const err = (await api('/api/v1/x').catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
    expect(String(err)).toMatch(/Cannot reach the controller/);
  });

  it('announces an expired session once on 401', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"unauthorized"}', { status: 401 })));
    const seen: string[] = [];
    vi.stubGlobal('window', { dispatchEvent: (e: Event) => seen.push(e.type) });
    vi.stubGlobal('localStorage', { removeItem: () => {} });
    await api('/api/v1/x').catch(() => undefined);
    expect(seen).toContain('netra-auth-expired');
  });
});

describe('errorBody', () => {
  it('returns the parsed JSON object and nothing else', () => {
    expect(errorBody('{"error":"no","code":"lease_rail_catch_all","breakGlassRequired":true}')).toEqual({ error: 'no', code: 'lease_rail_catch_all', breakGlassRequired: true });
    expect(errorBody('plain text')).toBeUndefined();
    expect(errorBody('[1,2]')).toBeUndefined();
    expect(errorBody('{not json')).toBeUndefined();
  });
});

describe('api() successful bodies', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('turns a 200 that is not JSON (a proxy login page) into an ApiError, not a raw SyntaxError', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<!doctype html><title>sign in</title>', { status: 200 })));
    const err = (await api('/api/v1/x').catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(String(err)).not.toMatch(/Unexpected token|JSON/);
  });

  it('resolves undefined for an empty 204 instead of throwing', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
    await expect(api('/api/v1/x', { method: 'DELETE' })).resolves.toBeUndefined();
  });
});

describe('keep me signed in', () => {
  const reply = (body: string, type = 'application/json') =>
    vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': type } }));

  it('asks for a remembered session only when told to', async () => {
    const f = reply('{"ok":true}');
    vi.stubGlobal('fetch', f);
    await openSession('k');
    await openSession('k', true);
    expect(f.mock.calls.map((c) => JSON.parse(c[1].body))).toEqual([{ token: 'k' }, { token: 'k', remember: true }]);
  });

  it('offers it only for a positive number of days from the controller', async () => {
    vi.stubGlobal('fetch', reply('{"rememberDays":30}'));
    expect(await rememberDays()).toBe(30);
    for (const [body, type] of [['{"rememberDays":0}', 'application/json'], ['{}', 'application/json'], ['<html>', 'text/html']]) {
      vi.stubGlobal('fetch', reply(body, type));
      expect(await rememberDays()).toBe(0);
    }
  });
});
