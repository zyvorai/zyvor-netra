// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Guards for the Firewall page's state-changing requests.

export type Selector = { namespace?: string; pod?: string; labels?: Record<string, string> };

/**
 * Builds a NetPol selector from the three form boxes. A label that is not key=value is refused: dropping it
 * would silently widen the selector (for example from one app to the whole namespace).
 */
export function selectorFrom(ns: string, pod: string, label: string): Selector {
  const sel: Selector = {};
  if (ns.trim()) sel.namespace = ns.trim();
  if (pod.trim()) sel.pod = pod.trim();
  if (label.trim()) {
    const [k, ...rest] = label.split('=');
    if (!k.trim() || !rest.length) throw new Error('Label selector must be key=value');
    sel.labels = { [k.trim()]: rest.join('=').trim() };
  }
  return sel;
}

/**
 * The shield config to send when only a protected-address list changes. It starts from what the controller
 * has saved, never from the form: an unapplied "enforce" or threshold in the form must not ride along.
 */
export function shieldListBody(saved: any, lists: { protectedIpv4?: string[]; protectedIpv6?: string[] }) {
  return {
    mode: saved?.mode || 'off',
    protectAll: !!saved?.protectAll,
    protectedIpv4: saved?.protectedIpv4 || [],
    protectedIpv6: saved?.protectedIpv6 || [],
    synPps: saved?.synPps || 0,
    udpPps: saved?.udpPps || 0,
    icmpPps: saved?.icmpPps || 0,
    otherPps: saved?.otherPps || 0,
    burstSeconds: saved?.burstSeconds || 0,
    ...lists,
  };
}

const DENY_ADD_PATHS = ['deny', 'cidr', 'port', 'uid', 'process', 'capability', 'dns', 'sni', 'rate', 'syn-drop', 'syn-drop-cidr'];

/**
 * The question to ask before adding a deny while enforcement is leased (it starts dropping at once, and the
 * lease rails only run when enforcement starts), or null when no question is needed.
 */
export function liveDenyPrompt(enforcing: boolean, method: string, path: string, body: unknown): string | null {
  if (!enforcing || method !== 'POST') return null;
  if (!DENY_ADD_PATHS.some((p) => path === `/api/v1/ebpf/${p}`)) return null;
  const what = Object.entries((body || {}) as Record<string, unknown>)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(', ');
  return `Enforcement is live: this deny starts dropping matching traffic immediately.\n\n${what}\n\nAdd it?`;
}
