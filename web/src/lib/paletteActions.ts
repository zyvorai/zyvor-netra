// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import type { RankItem } from './fuzzy';
import type { ThemePreference } from '../theme';

/** Palette quick actions. Every one is local and read-only: it changes how the console looks or where it points, never cluster state. */
export type PaletteAction = RankItem & { kind: 'theme' | 'help'; theme?: ThemePreference };

export const PALETTE_ACTIONS: PaletteAction[] = [
  { id: 'action:theme-light', kind: 'theme', theme: 'light', label: 'Switch to light theme', group: 'Action', keywords: ['appearance', 'light mode'] },
  { id: 'action:theme-dark', kind: 'theme', theme: 'dark', label: 'Switch to dark theme', group: 'Action', keywords: ['appearance', 'dark mode'] },
  { id: 'action:theme-system', kind: 'theme', theme: 'system', label: 'Match system theme', group: 'Action', keywords: ['appearance', 'auto'] },
  { id: 'action:shortcuts', kind: 'help', label: 'Keyboard shortcuts', group: 'Action', keywords: ['help', 'keys', '?'] },
];
