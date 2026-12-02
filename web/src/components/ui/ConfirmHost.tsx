// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useRef, useState } from 'react';
import { CONFIRM_EVENT, confirmHostMounted, phraseMatches, type ConfirmRequest } from '../../lib/confirm';

export default function ConfirmHost() {
  const [req, setReq] = useState<ConfirmRequest | null>(null);
  const [typed, setTyped] = useState('');
  const dialog = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);

  useEffect(() => {
    confirmHostMounted(1);
    const onReq = (e: Event) => {
      opener.current = document.activeElement;
      setTyped('');
      setReq((e as CustomEvent<ConfirmRequest>).detail);
    };
    window.addEventListener(CONFIRM_EVENT, onReq);
    return () => {
      confirmHostMounted(-1);
      window.removeEventListener(CONFIRM_EVENT, onReq);
    };
  }, []);

  useEffect(() => {
    const d = dialog.current;
    if (req && d && !d.open) d.showModal();
  }, [req]);

  const finish = (ok: boolean) => {
    const r = req;
    dialog.current?.close();
    setReq(null);
    if (opener.current instanceof HTMLElement) opener.current.focus();
    r?.resolve(ok);
  };

  if (!req) return null;
  const ready = phraseMatches(req.typed, typed);
  return (
    <dialog
      ref={dialog}
      className="confirm-dialog"
      aria-labelledby="confirm-title"
      aria-describedby="confirm-body"
      onCancel={(e) => {
        e.preventDefault();
        finish(false);
      }}
    >
      <form
        method="dialog"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) finish(true);
        }}
      >
        <h2 id="confirm-title">{req.title}</h2>
        {req.body && (
          <p id="confirm-body" className="confirm-dialog__body">
            {req.body}
          </p>
        )}
        {req.typed && (
          <label className="confirm-dialog__typed">
            <span>
              Type <code>{req.typed}</code> to confirm
            </span>
            <input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              autoFocus
              aria-invalid={typed !== '' && !ready}
            />
          </label>
        )}
        <div className="confirm-dialog__actions">
          <button type="button" className="btn-secondary" onClick={() => finish(false)} autoFocus={!req.typed}>
            Cancel
          </button>
          <button type="submit" className={req.danger ? 'danger' : 'primary'} disabled={!ready}>
            {req.confirmLabel || 'Confirm'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
