// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Breakpoints for the top navigation. They mirror the max-width media queries
// in styles/responsive.css (and the 1020px strip rule in styles.css), so keep
// the three in step.
export const NAV_STRIP_MAX = 1020; // at or below: the menu is a scrolling strip
export const NAV_MENU_MAX = 900; // at or below: the menu collapses behind a button
export const PHONE_MAX = 600;

export type NavLayout = 'full' | 'strip' | 'menu';

/** Which navigation layout a viewport width (CSS px) gets. */
export function navLayout(width: number): NavLayout {
  if (!Number.isFinite(width) || width <= 0) return 'full';
  if (width <= NAV_MENU_MAX) return 'menu';
  if (width <= NAV_STRIP_MAX) return 'strip';
  return 'full';
}

export const NAV_MENU_QUERY = `(max-width: ${NAV_MENU_MAX}px)`;
export const COARSE_POINTER_QUERY = '(pointer: coarse)';

/**
 * Hover should open a mega-menu only with a fine pointer on the full layout.
 * On touch a tap synthesises mouseenter then click, and the pair would open
 * and immediately close the panel; in the collapsed menu panels are accordions
 * driven by click alone.
 */
export function hoverOpensMenus(layout: NavLayout, coarsePointer: boolean): boolean {
  return layout !== 'menu' && !coarsePointer;
}

/** Whether the viewport currently needs the collapsed menu (false outside a browser). */
export function matchesMenuLayout(win: Pick<Window, 'matchMedia'> | undefined = typeof window === 'undefined' ? undefined : window): boolean {
  return !!win?.matchMedia?.(NAV_MENU_QUERY).matches;
}

export function matchesCoarsePointer(win: Pick<Window, 'matchMedia'> | undefined = typeof window === 'undefined' ? undefined : window): boolean {
  return !!win?.matchMedia?.(COARSE_POINTER_QUERY).matches;
}
