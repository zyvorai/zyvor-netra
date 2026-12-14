// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useMemo, useRef, useState } from 'react';
import '../../styles/palette.css';
import { isPaletteShortcut, paletteEntries } from '../../lib/palette';
import { rankItems, type RankItem } from '../../lib/fuzzy';
import { parseRecents, pushRecent, RECENTS_KEY } from '../../lib/recents';
import { PALETTE_ACTIONS } from '../../lib/paletteActions';
import type { Page } from '../../lib/navGroups';
import { applyPreference } from '../../theme';

export const OPEN_PALETTE_EVENT = 'netra-open-palette';
export const OPEN_SHORTCUTS_EVENT = 'netra-open-shortcuts';

const PAGE_ITEMS: (RankItem & { page: Page })[] = paletteEntries().map((e) => ({ id: e.page, page: e.page, label: e.label, group: e.group, keywords: e.aliases, blurb: e.blurb }));
const KNOWN = new Set<string>(PAGE_ITEMS.map((p) => p.id));
const ITEMS: RankItem[] = [...PAGE_ITEMS, ...PALETTE_ACTIONS];

function loadRecents(): string[] {
  try {
    return parseRecents(localStorage.getItem(RECENTS_KEY), KNOWN);
  } catch {
    return [];
  }
}
function saveRecents(list: string[]) {
  try {
    localStorage.setItem(RECENTS_KEY, JSON.stringify(list));
  } catch {
    /* storage unavailable: recents just do not persist */
  }
}

/** Ctrl/Cmd+K: fuzzy-find any page or a safe local action. Recent pages come first. A native modal dialog traps focus; the opener gets it back on close. */
export default function CommandPalette({ onGo }: { onGo: (p: Page) => void }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [recents, setRecents] = useState<string[]>([]);
  const dialog = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  const hits = useMemo(() => rankItems(ITEMS, query, recents), [query, recents]);

  useEffect(() => {
    const show = () => {
      if (!open) opener.current = document.activeElement;
      setRecents(loadRecents());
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
  }, [open]);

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
    const page = PAGE_ITEMS.find((p) => p.id === hit.id);
    if (page) {
      saveRecents(pushRecent(loadRecents(), page.id));
      close(false);
      onGo(page.page);
      return;
    }
    const action = PALETTE_ACTIONS.find((a) => a.id === hit.id);
    close(action?.kind !== 'help');
    if (action?.kind === 'theme' && action.theme) applyPreference(action.theme);
    if (action?.kind === 'help') window.dispatchEvent(new Event(OPEN_SHORTCUTS_EVENT));
  };

  if (!open) return null;
  const recentSet = new Set(recents);
  const showRecentTag = !query.trim();
  const listId = 'palette-list';
  return (
    <dialog ref={dialog} className="palette palette-v2" aria-label="Command palette" onCancel={(e) => { e.preventDefault(); close(); }} onClick={(e) => { if (e.target === dialog.current) close(); }}>
      <input
        className="input-field palette__input"
        role="combobox"
        aria-expanded="true"
        aria-haspopup="listbox"
        aria-autocomplete="list"
        aria-controls={listId}
        aria-activedescendant={hits[active] ? `palette-opt-${active}` : undefined}
        aria-label="Search pages and actions"
        placeholder="Go to a page or run an action…"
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
          } else if (e.key === 'Home' && e.ctrlKey) {
            e.preventDefault();
            setActive(0);
          } else if (e.key === 'Enter') {
            e.preventDefault();
            go(active);
          }
        }}
      />
      <ul id={listId} role="listbox" aria-label="Results" className="palette__list">
        {hits.map((h, i) => (
          <li
            key={h.id}
            id={`palette-opt-${i}`}
            role="option"
            aria-selected={i === active}
            className={i === active ? 'active' : ''}
            onMouseMove={() => setActive(i)}
            onClick={() => go(i)}
          >
            <span className="palette__label">{h.label}</span>
            <span className="palette__meta">
              {showRecentTag && recentSet.has(h.id) && <span className="palette__recent">Recent</span>}
              <span className="palette__group">{h.group}</span>
            </span>
          </li>
        ))}
      </ul>
      {hits.length === 0 && (
        <p className="palette__none" role="status">
          No page or action matches “{query}”. Try a word from what it shows, like “dns” or “lease”.
        </p>
      )}
      <p className="palette__foot" aria-hidden>
        <kbd>↑</kbd><kbd>↓</kbd> move <kbd>Enter</kbd> open <kbd>Esc</kbd> close
      </p>
    </dialog>
  );
}
