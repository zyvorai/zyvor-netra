import { beforeEach, describe, expect, it, vi } from 'vitest';

const store = new Map<string, string>();
let throwing = false;
vi.stubGlobal('localStorage', {
  getItem: (k: string) => {
    if (throwing) throw new Error('denied');
    return store.get(k) ?? null;
  },
  setItem: (k: string, v: string) => {
    if (throwing) throw new Error('denied');
    store.set(k, v);
  },
});
const attrs = new Map<string, string>();
vi.stubGlobal('document', {
  documentElement: {
    setAttribute: (k: string, v: string) => attrs.set(k, v),
    getAttribute: (k: string) => attrs.get(k) ?? null,
  },
  querySelector: () => null,
});
let search = '';
vi.stubGlobal('location', {
  get search() {
    return search;
  },
});

import { applyDensity, initialDensity, paintDensity, paintedDensity, parseDensity, readStoredDensity, resolveDensity } from './density';
import initScript from '../../public/theme-init.js?raw';

describe('density', () => {
  beforeEach(() => {
    store.clear();
    attrs.clear();
    throwing = false;
    search = '';
  });

  it('parses only the two known values', () => {
    expect(parseDensity('compact')).toBe('compact');
    expect(parseDensity('comfortable')).toBe('comfortable');
    expect(parseDensity('tight')).toBeNull();
    expect(parseDensity(null)).toBeNull();
  });

  it('defaults to comfortable', () => {
    expect(resolveDensity('', null)).toBe('comfortable');
    expect(initialDensity()).toBe('comfortable');
  });

  it('?density=compact gives compact, and beats a stored comfortable', () => {
    expect(resolveDensity('?density=compact', null)).toBe('compact');
    expect(resolveDensity('?density=compact', 'comfortable')).toBe('compact');
    expect(resolveDensity('?a=1&density=comfortable', 'compact')).toBe('comfortable');
  });

  it('ignores a junk query value and falls back to storage', () => {
    expect(resolveDensity('?density=huge', 'compact')).toBe('compact');
    expect(resolveDensity('?density=huge', 'junk')).toBe('comfortable');
  });

  it('applies and persists a choice; painting alone does not persist', () => {
    applyDensity('compact');
    expect(attrs.get('data-density')).toBe('compact');
    expect(store.get('netra-density')).toBe('compact');
    expect(readStoredDensity()).toBe('compact');
    expect(paintedDensity()).toBe('compact');
    store.clear();
    paintDensity('comfortable');
    expect(store.size).toBe(0);
    expect(paintedDensity()).toBe('comfortable');
  });

  it('survives unavailable storage', () => {
    throwing = true;
    expect(readStoredDensity()).toBeNull();
    expect(() => applyDensity('compact')).not.toThrow();
    expect(paintedDensity()).toBe('compact');
  });

  it('the pre-paint script agrees with the app for every query and stored state', () => {
    const run = () => new Function('window', 'location', initScript)({ matchMedia: () => ({ matches: false }) }, { search });
    for (const q of ['', '?density=compact', '?density=comfortable', '?density=huge']) {
      for (const s of [null, 'compact', 'comfortable', 'junk']) {
        store.clear();
        attrs.clear();
        search = q;
        if (s) store.set('netra-density', s);
        const expected = initialDensity();
        run();
        expect(attrs.get('data-density'), `${q} / ${s}`).toBe(expected);
      }
    }
  });
});
