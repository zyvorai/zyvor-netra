// Display density: "comfortable" (default) or "compact". It is a preference on
// <html data-density>; the stylesheet scales spacing tokens from it and nothing
// else. Pure resolution first, thin DOM/storage wrappers after. Keep the rules
// in step with public/theme-init.js (density.test.ts runs both and compares).

export type Density = 'comfortable' | 'compact';

export const DENSITY_KEY = 'netra-density';
export const DENSITY_PARAM = 'density';
export const DEFAULT_DENSITY: Density = 'comfortable';

/** Narrow an untrusted string to a density, or null. */
export function parseDensity(value: string | null | undefined): Density | null {
  return value === 'compact' || value === 'comfortable' ? value : null;
}

/** The query string beats the stored choice, which beats the default. */
export function resolveDensity(search: string, stored: string | null | undefined): Density {
  let fromUrl: string | null = null;
  try {
    fromUrl = new URLSearchParams(search).get(DENSITY_PARAM);
  } catch {
    /* malformed query: ignore */
  }
  return parseDensity(fromUrl) ?? parseDensity(stored) ?? DEFAULT_DENSITY;
}

export function readStoredDensity(): Density | null {
  try {
    return parseDensity(localStorage.getItem(DENSITY_KEY));
  } catch {
    return null;
  }
}

/** The density to paint at start-up: ?density=, then the stored choice, then comfortable. */
export function initialDensity(): Density {
  const search = typeof location !== 'undefined' ? location.search : '';
  return resolveDensity(search, readStoredDensity());
}

/** Paint a density on <html> without remembering it (used for the ?density= override). */
export function paintDensity(density: Density) {
  document.documentElement.setAttribute('data-density', density);
}

/** Paint a density and remember it. */
export function applyDensity(density: Density) {
  paintDensity(density);
  try {
    localStorage.setItem(DENSITY_KEY, density);
  } catch {
    /* ignore */
  }
}

/** The density currently on screen. */
export function paintedDensity(): Density {
  return document.documentElement.getAttribute('data-density') === 'compact' ? 'compact' : 'comfortable';
}
