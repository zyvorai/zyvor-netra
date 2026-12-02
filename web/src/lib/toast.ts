// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// A toast is an event, so any code (a click handler, a hook) can announce a result without a
// provider; <ToastHost/> in App listens and shows it in an aria-live region.
export type ToastTone = 'info' | 'success' | 'error';
export type ToastDetail = { id: number; message: string; tone: ToastTone };

export const TOAST_EVENT = 'netra-toast';
let seq = 0;

export function toast(message: string, tone: ToastTone = 'info'): void {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent<ToastDetail>(TOAST_EVENT, { detail: { id: ++seq, message, tone } }));
}

/** Copy text and tell the person it worked (or that the browser refused). */
export async function copyText(text: string, what = 'Copied'): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied to the clipboard`, 'success');
    return true;
  } catch {
    toast('Copy was blocked by the browser. Select the text and copy it by hand.', 'error');
    return false;
  }
}
