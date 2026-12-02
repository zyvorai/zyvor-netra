// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useMemo, useRef, useState } from 'react';
import { filterPages, isPaletteShortcut } from '../../lib/palette';
import type { Page } from '../../lib/navGroups';

export const OPEN_PALETTE_EVENT = 'netra-open-palette';

/** Ctrl/Cmd+K: type part of a page name and jump to it. 53 pages are too many to hunt through menus. */
export default function CommandPalette({ onGo }: { onGo: (p: Page) => void }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  const hits = useMemo(() => filterPages(query), [query]);

  useEffect(() => {
    const show = () => {
      opener.current = document.activeElement;
      setQuery('');
      setActive(0);
      setOpen(true);
    };
    const onKey = (e: KeyboardEvent) => {
      if (isPaletteShortcut(e)) {
        e.preventDefault();
        show();
      }
    };
    document.addEventListener('keydown', onKey);
    window.addEventListener(OPEN_PALETTE_EVENT, show);
    return () => {
      document.removeEventListener('keydown', onKey);
      window.removeEventListener(OPEN_PALETTE_EVENT, show);
    };
  }, []);

  useEffect(() => {
    const d = dialog.current;
    if (open && d && !d.open) d.showModal();
  }, [open]);

  useEffect(() => {
    document.getElementById(`palette-opt-${active}`)?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  const close = (restore = true) => {
    dialog.current?.close();
    setOpen(false);
    if (restore && opener.current instanceof HTMLElement) opener.current.focus();
  };
  const go = (i: number) => {
    const hit = hits[i];
    if (!hit) return;
    close(false);
    onGo(hit.page);
  };

  if (!open) return null;
  return (
    <dialog ref={dialog} className="palette" aria-label="Go to page" onCancel={(e) => { e.preventDefault(); close(); }} onClick={(e) => { if (e.target === dialog.current) close(); }}>
      <input
        className="input-field palette__input"
        role="combobox"
        aria-expanded="true"
        aria-controls="palette-list"
        aria-activedescendant={hits[active] ? `palette-opt-${active}` : undefined}
        aria-label="Go to page"
        placeholder="Go to page…  (type a name, Enter to open)"
        value={query}
        autoFocus
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setActive((a) => Math.min(a + 1, hits.length - 1));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setActive((a) => Math.max(a - 1, 0));
          } else if (e.key === 'Enter') {
            e.preventDefault();
            go(active);
          }
        }}
      />
      <ul id="palette-list" role="listbox" aria-label="Pages" className="palette__list">
        {hits.map((h, i) => (
          <li
            key={h.page}
            id={`palette-opt-${i}`}
            role="option"
            aria-selected={i === active}
            className={i === active ? 'active' : ''}
            onMouseMove={() => setActive(i)}
            onClick={() => go(i)}
          >
            <span className="palette__label">{h.label}</span>
            <span className="palette__group">{h.group}</span>
          </li>
        ))}
      </ul>
      {hits.length === 0 && (
        <p className="palette__none" role="status">
          No page matches “{query}”. Try a word from what it shows, like “dns” or “lease”.
        </p>
      )}
    </dialog>
  );
}
