// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// An in-page confirmation for actions that cannot be undone. Unlike window.confirm it can say
// exactly what will happen, and for the irreversible ones it asks for the name to be typed.
export type ConfirmOptions = {
  title: string;
  /** What will happen and what cannot be undone. */
  body?: string;
  confirmLabel?: string;
  /** When set, the confirm button stays disabled until this exact text is typed. */
  typed?: string;
  danger?: boolean;
};
export type ConfirmRequest = ConfirmOptions & { resolve: (ok: boolean) => void };

export const CONFIRM_EVENT = 'netra-confirm';
let hosts = 0;
export const confirmHostMounted = (delta: number) => {
  hosts += delta;
};

/** Typed confirmation matches when the trimmed text is exactly the expected name. */
export function phraseMatches(expected: string | undefined, typed: string): boolean {
  return !expected || typed.trim() === expected;
}

/** Resolves true on confirm, false on cancel/Escape. Falls back to window.confirm when no dialog host is mounted. */
export function confirmAction(opts: ConfirmOptions): Promise<boolean> {
  if (typeof window === 'undefined') return Promise.resolve(false);
  if (hosts === 0) return Promise.resolve(window.confirm([opts.title, opts.body].filter(Boolean).join('\n\n')));
  return new Promise((resolve) => {
    window.dispatchEvent(new CustomEvent<ConfirmRequest>(CONFIRM_EVENT, { detail: { ...opts, resolve } }));
  });
}
