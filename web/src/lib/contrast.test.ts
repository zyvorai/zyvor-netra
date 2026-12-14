import { describe, expect, it } from 'vitest';
import { composite, contrastRatio, parseColor, parseTokenBlock, type Rgba } from './contrast';

const c = (s: string): Rgba => {
  const v = parseColor(s);
  if (!v) throw new Error(`unparseable colour: ${s}`);
  return v;
};

describe('contrast maths', () => {
  it('matches the WCAG reference values', () => {
    expect(contrastRatio(c('#000'), c('#fff'))).toBeCloseTo(21, 5);
    expect(contrastRatio(c('#777777'), c('#ffffff'))).toBeCloseTo(4.48, 2);
    expect(contrastRatio(c('#fff'), c('#fff'))).toBeCloseTo(1, 5);
  });
  it('flattens translucent colours', () => {
    const flat = composite(c('rgba(0,0,0,0.5)'), c('#fff'));
    expect(Math.round(flat.r)).toBe(128);
  });
  it('rejects what it cannot read', () => {
    expect(parseColor('var(--x)')).toBeNull();
  });
});

// Vitest blanks CSS imports (even ?raw), and the web tsconfig carries no node
// types, so read the stylesheet through an untyped dynamic import.
const nodeFs: { readFileSync(p: URL, enc: string): string } = await import(/* @vite-ignore */ 'node:' + 'fs');
const css = nodeFs.readFileSync(new URL('../styles.css', import.meta.url), 'utf8');
const light = parseTokenBlock(css, ':root');
const dark = { ...light, ...parseTokenBlock(css, ':root[data-theme="dark"],\n.terminal') };

// The dark block's selector spans two lines; parseTokenBlock matches it verbatim.
const themes = { light, dark } as const;

/** Surfaces text is drawn on. */
const SURFACES = ['--bg-page', '--bg-elevated', '--bg-elevated-2'] as const;

/** Body-text roles: need 4.5:1 on every surface. */
const BODY = [
  '--text-primary',
  '--text-secondary',
  '--text-tertiary',
  '--text-faint',
  '--apple-link',
  '--danger',
  '--accent-cyan-text',
  '--accent-green-text',
  '--accent-amber-text',
  '--accent-purple-text',
  '--success-text',
  '--warning-text',
  '--nav-link',
  '--nav-link-active',
] as const;

/** Tinted status backgrounds and the text drawn on them. */
const TINTED: Array<[text: string, bg: string]> = [
  ['--success-text', '--success-bg'],
  ['--warning-text', '--warning-bg'],
  ['--danger', '--danger-bg'],
  ['--apple-link', '--info-bg'],
  ['--accent-cyan-text', '--info-bg'],
];

function resolve(theme: Record<string, string>, name: string, over?: Rgba): Rgba {
  if (theme[name] === undefined) throw new Error(`token ${name} missing (${Object.keys(theme).length} parsed)`);
  const v = parseColor(theme[name]);
  if (!v) throw new Error(`${name} is not a plain colour: ${theme[name]}`);
  return v.a < 1 && over ? composite(v, over) : v;
}

for (const [name, theme] of Object.entries(themes)) {
  describe(`${name} theme contrast`, () => {
    for (const surface of SURFACES) {
      const bg = resolve(theme, surface);
      for (const role of BODY) {
        it(`${role} on ${surface} >= 4.5`, () => {
          expect(contrastRatio(resolve(theme, role, bg), bg)).toBeGreaterThanOrEqual(4.5);
        });
      }
    }
    for (const [text, tint] of TINTED) {
      it(`${text} on ${tint} >= 4.5`, () => {
        const base = resolve(theme, '--bg-elevated');
        const bg = resolve(theme, tint, base);
        expect(contrastRatio(resolve(theme, text, bg), bg)).toBeGreaterThanOrEqual(4.5);
      });
    }
    for (const fill of ['--apple-blue', '--apple-blue-hover', '--danger-fill', '--btn-secondary', '--btn-secondary-hover']) {
      it(`white text on ${fill} >= 4.5`, () => {
        expect(contrastRatio(c('#ffffff'), resolve(theme, fill))).toBeGreaterThanOrEqual(4.5);
      });
    }
    it('terminal dim text on the terminal surface >= 4.5', () => {
      expect(contrastRatio(resolve(theme, '--terminal-text-dim'), resolve(theme, '--terminal-bg'))).toBeGreaterThanOrEqual(4.5);
    });
    for (const surface of ['--bg-page', '--bg-elevated'] as const) {
      const bg = resolve(theme, surface);
      for (const g of ['--accent-cyan', '--accent-green', '--accent-purple', '--danger']) {
        it(`graphic ${g} on ${surface} >= 3`, () => {
          expect(contrastRatio(resolve(theme, g, bg), bg)).toBeGreaterThanOrEqual(3);
        });
      }
      it(`--border-input on ${surface} >= 3 (UI boundary)`, () => {
        expect(contrastRatio(resolve(theme, '--border-input'), bg)).toBeGreaterThanOrEqual(3);
      });
      it(`--apple-blue focus ring on ${surface} >= 3`, () => {
        expect(contrastRatio(resolve(theme, '--apple-blue'), bg)).toBeGreaterThanOrEqual(3);
      });
      it(`--btn-secondary fill vs ${surface} >= 3`, () => {
        expect(contrastRatio(resolve(theme, '--btn-secondary'), bg)).toBeGreaterThanOrEqual(3);
      });
    }
  });
}

describe('prefers-contrast: more', () => {
  const at = css.indexOf('@media (prefers-contrast: more)');
  const moreLight = parseTokenBlock(css, '  :root', at);
  const moreDark = parseTokenBlock(css, '  :root[data-theme="dark"],\n  .terminal', at);
  const alpha = (v: string) => parseColor(v)!.a;

  it('has a block for each theme', () => {
    expect(at).toBeGreaterThan(0);
    expect(Object.keys(moreLight).length).toBeGreaterThan(3);
    expect(Object.keys(moreDark).length).toBeGreaterThan(3);
  });

  for (const [name, base, more] of [
    ['light', light, moreLight],
    ['dark', dark, moreDark],
  ] as const) {
    it(`${name}: hairlines get stronger`, () => {
      for (const t of ['--border', '--border-strong', '--hairline-1']) {
        expect(alpha(more[t])).toBeGreaterThan(alpha(base[t]));
      }
    });
    it(`${name}: text and input borders get higher contrast, still >= 7:1 for copy`, () => {
      const bg = resolve({ ...base, ...more }, '--bg-elevated');
      for (const t of ['--text-secondary', '--text-tertiary', '--text-faint', '--border-input']) {
        const before = contrastRatio(resolve(base, t), resolve(base, '--bg-elevated'));
        const after = contrastRatio(resolve(more, t), bg);
        expect(after, t).toBeGreaterThan(before);
      }
      for (const t of ['--text-secondary', '--text-tertiary', '--text-faint']) {
        expect(contrastRatio(resolve(more, t), bg), t).toBeGreaterThanOrEqual(7);
      }
    });
  }
});

describe('motion and focus rules', () => {
  it('reduced motion zeroes every transition and animation', () => {
    const m = css.indexOf('@media (prefers-reduced-motion: reduce) {\n  *,');
    expect(m).toBeGreaterThan(0);
    const body = css.slice(m, css.indexOf('\n}\n', m));
    expect(body).toMatch(/animation-duration: 0\.01ms !important/);
    expect(body).toMatch(/transition-duration: 0\.01ms !important/);
  });
  it('compact density changes spacing tokens only', () => {
    const compact = parseTokenBlock(css, ':root[data-density="compact"]');
    expect(Object.keys(compact).length).toBeGreaterThan(3);
    for (const k of Object.keys(compact)) expect(k).toMatch(/pad|gap/);
    expect(compact['--hit-min']).toBeUndefined();
  });
  it('every focus ring uses an outline so it survives forced colours', () => {
    expect(css).toMatch(/:focus-visible\s*\{\s*outline: 2px solid var\(--apple-blue\)/);
  });
});
