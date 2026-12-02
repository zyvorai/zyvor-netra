// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useState } from 'react';
import { TOAST_EVENT, type ToastDetail } from '../../lib/toast';

const SHOW_MS = 4500;

export default function ToastHost() {
  const [items, setItems] = useState<ToastDetail[]>([]);
  useEffect(() => {
    const timers = new Set<ReturnType<typeof setTimeout>>();
    const onToast = (e: Event) => {
      const d = (e as CustomEvent<ToastDetail>).detail;
      setItems((cur) => [...cur.slice(-2), d]);
      const t = setTimeout(() => {
        timers.delete(t);
        setItems((cur) => cur.filter((x) => x.id !== d.id));
      }, SHOW_MS);
      timers.add(t);
    };
    window.addEventListener(TOAST_EVENT, onToast);
    return () => {
      window.removeEventListener(TOAST_EVENT, onToast);
      timers.forEach(clearTimeout);
    };
  }, []);
  return (
    <div className="toast-host" role="status" aria-live="polite" aria-atomic="false">
      {items.map((t) => (
        <p key={t.id} className={`toast toast--${t.tone}`}>
          {t.message}
        </p>
      ))}
    </div>
  );
}
