// The dashboard session is an HttpOnly cookie set by the controller.
// The bearer is not written to localStorage or sessionStorage: those are
// readable by any script on the page.
export async function openSession(token: string, remember = false): Promise<boolean> {
  const r = await fetch('/api/v1/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(remember ? { token, remember } : { token }),
  });
  return r.ok;
}

/** Days "Keep me signed in on this device" would last; 0 when the controller does not offer it. */
export async function rememberDays(): Promise<number> {
  try {
    const r = await fetch('/api/v1/session', { headers: { Accept: 'application/json' } });
    if (!r.ok || !(r.headers.get('content-type') || '').includes('application/json')) return 0;
    const days = (await r.json())?.rememberDays;
    return Number.isInteger(days) && days > 0 ? days : 0;
  } catch {
    return 0;
  }
}

export function clearSession(): void {
  try {
    localStorage.removeItem('netra-token');
  } catch {
    /* private mode or a torn-down test environment */
  }
  void fetch('/api/v1/session', { method: 'DELETE' }).catch(() => {});
}

export async function sessionAlive(): Promise<boolean> {
  let legacy = '';
  try {
    legacy = localStorage.getItem('netra-token') || '';
  } catch {
    legacy = '';
  }
  if (legacy) {
    const opened = await openSession(legacy);
    try {
      localStorage.removeItem('netra-token');
    } catch {
      /* ignore */
    }
    if (!opened) return false;
  }
  try {
    const r = await fetch('/api/v1/whoami', { headers: { Accept: 'application/json' } });
    return r.ok;
  } catch {
    return false;
  }
}

function headers(extra: Record<string, string> = {}) {
  return { ...extra };
}

/** The controller answers failures as {"error":"…"}; show the message, not the JSON envelope. */
export function errorMessage(body: string): string {
  const text = body.trim();
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      const msg = typeof parsed?.error === 'string' ? parsed.error : typeof parsed?.message === 'string' ? parsed.message : '';
      if (msg) return msg;
    } catch {
      /* not JSON after all — fall through to the raw text */
    }
  }
  return text;
}

/** The JSON object the controller sent with an error, or undefined for anything else. */
export function errorBody(body: string): Record<string, unknown> | undefined {
  const text = body.trim();
  if (!text.startsWith('{')) return undefined;
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A failed API call. `message` is written for the person looking at the page (never the raw JSON
 * envelope, never an "Error: " prefix), `detail` keeps what the controller said, and `toString()`
 * returns the message so the many `setErr(String(e))` call sites show it as is.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  /** The parsed JSON error body, when the controller sent one (for example a rail `code`). */
  readonly body?: Record<string, unknown>;
  constructor(status: number, detail: string, body?: Record<string, unknown>) {
    super(friendlyError(status, detail));
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
    this.body = body;
  }
  override toString(): string {
    return this.message;
  }
}

/** Go's connection errors name a host, a port and a resolver; none of that helps the person reading a page. */
const NO_CLUSTER = /kubernetes\.default\.svc|kubeconfig|in-cluster|no such host|connection refused|dial tcp|i\/o timeout|KUBERNETES_SERVICE/i;
const NO_HUBBLE = /rpc error|name resolver|hubble|produced zero addresses/i;
const HUBBLE_DISABLED = /Hubble integration is disabled/i;

/** What the Flows page shows when Hubble is switched off on purpose, which is not a failure. */
export const HUBBLE_OFF_MESSAGE = 'Hubble is off on this install. Flows and the pages built from agent reports work without it.';

/** What a status means to an operator, with what the controller said appended when it adds something. */
export function friendlyError(status: number, detail: string): string {
  const said = detail.trim().replace(/^Error:\s*/i, '');
  const tail = said ? ` (${said})` : '';
  const gateway = status === 502 || status === 503 || status === 504;
  if (gateway && HUBBLE_DISABLED.test(said)) return HUBBLE_OFF_MESSAGE;
  if (gateway && NO_HUBBLE.test(said)) {
    return 'Hubble Relay is not reachable from the controller. Flows and the other pages that use agent reports work without it.';
  }
  if (gateway && NO_CLUSTER.test(said)) {
    return 'The controller cannot reach a Kubernetes cluster, which this page reads pods and workloads from. Run the controller in a cluster or give it a kubeconfig; pages built from agent reports still work.';
  }
  switch (status) {
    case 0:
      return 'Cannot reach the controller. Check the network connection; live pages retry on their own.';
    case 401:
      return 'Your session has expired. Sign in again to continue.';
    case 403:
      return `You do not have permission to do this${tail}.`;
    case 404:
      return said ? `Not found: ${said}` : 'The controller does not have this resource, or this build does not support it.';
    case 409:
      return said || 'This conflicts with the current state. Refresh and try again.';
    case 429:
      return 'Too many requests. Wait a few seconds and try again.';
    case 502:
    case 503:
    case 504:
      return said
        ? `${said}. The controller could not get an answer from the backend behind this page.`
        : 'The controller could not get an answer from the backend behind this page.';
    default:
      return said || `The controller answered ${status}.`;
  }
}

export async function api<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  let r: Response;
  try {
    r = await fetch(path, { ...init, headers: headers((init.headers as Record<string, string>) || {}) });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiError(0, e instanceof Error ? e.message : '');
  }
  if (!r.ok) {
    if (r.status === 401) {
      clearSession();
      window.dispatchEvent(new Event('netra-auth-expired'));
    }
    const text = await r.text();
    throw new ApiError(r.status, errorMessage(text) || r.statusText, errorBody(text));
  }
  const body = await r.text();
  if (!body.trim()) return undefined as T;
  try {
    return JSON.parse(body) as T;
  } catch {
    // A 200 that is not JSON is usually a proxy or login page in front of the controller.
    throw new ApiError(r.status, 'The controller answered with a page that is not an API reply.');
  }
}

export function streamURL(path: string) {
  return path;
}

export function authHeaders() {
  return headers();
}

/** Same-origin WebSocket. The session cookie is sent on the handshake; the token is not put in the query string. */
export function wsURL(path: string) {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return new URL(path, `${proto}//${location.host}`).toString();
}
