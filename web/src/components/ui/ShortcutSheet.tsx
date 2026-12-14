// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useRef, useState } from 'react';
import '../../styles/palette.css';
import type { Page } from '../../lib/navGroups';
import { isTypingTarget, SHORTCUT_ROWS, stepSequence, type SeqState } from '../../lib/shortcuts';
import { OPEN_SHORTCUTS_EVENT } from './CommandPalette';

/** Owns the "?" sheet and the "g then letter" jumps. Keys are ignored while typing and while another dialog is open. */
export default function ShortcutSheet({ onGo }: { onGo: (p: Page) => void }) {
  const [open, setOpen] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  const seq = useRef<SeqState>({ pendingAt: null });
  const goRef = useRef(onGo);
  goRef.current = onGo;

  useEffect(() => {
    const show = () => {
      if (!document.querySelector('dialog[open]')) opener.current = document.activeElement;
      setOpen(true);
    };
    const onKey = (e: KeyboardEvent) => {
      if (document.querySelector('dialog[open]')) return;
      const r = stepSequence(seq.current, e, Date.now(), isTypingTarget(e.target as HTMLElement | null));
      seq.current = r.state;
      if (r.action?.type === 'help') {
        e.preventDefault();
        show();
      } else if (r.action?.type === 'go') {
        e.preventDefault();
        goRef.current(r.action.page);
      }
    };
    document.addEventListener('keydown', onKey);
    window.addEventListener(OPEN_SHORTCUTS_EVENT, show);
    return () => {
      document.removeEventListener('keydown', onKey);
      window.removeEventListener(OPEN_SHORTCUTS_EVENT, show);
    };
  }, []);

  useEffect(() => {
    const d = dialog.current;
    if (open && d && !d.open) d.showModal();
  }, [open]);

  const close = () => {
    dialog.current?.close();
    setOpen(false);
    if (opener.current instanceof HTMLElement) opener.current.focus();
  };

  if (!open) return null;
  return (
    <dialog ref={dialog} className="palette palette-v2 shortcut-sheet" aria-labelledby="shortcut-title" onCancel={(e) => { e.preventDefault(); close(); }} onClick={(e) => { if (e.target === dialog.current) close(); }}>
      <h2 id="shortcut-title">Keyboard shortcuts</h2>
      <p className="shortcut-sheet__note">Shortcuts are off while you type in a field. “g” then a letter must be pressed within a second.</p>
      <dl className="shortcut-sheet__list">
        {SHORTCUT_ROWS.map((r) => (
          <div key={r.keys}>
            <dt>
              {r.keys.split(' ').map((k, i) => (
                <kbd key={i}>{k}</kbd>
              ))}
            </dt>
            <dd>{r.what}</dd>
          </div>
        ))}
      </dl>
      <button type="button" className="shortcut-sheet__close" onClick={close} autoFocus>
        Close
      </button>
    </dialog>
  );
}
