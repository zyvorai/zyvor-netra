// WCAG 2.x contrast maths over the colour tokens in styles.css. Pure: the test
// feeds it the stylesheet text, nothing here touches the DOM.

export interface Rgba {
  r: number;
  g: number;
  b: number;
  a: number;
}

/** Parse #rgb, #rrggbb, rgb() or rgba(). Returns null for anything else (var(), gradients). */
export function parseColor(input: string): Rgba | null {
  const s = input.trim().toLowerCase();
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(s);
  if (hex) {
    const h = hex[1].length === 3 ? hex[1].replace(/./g, (c) => c + c) : hex[1];
    return { r: parseInt(h.slice(0, 2), 16), g: parseInt(h.slice(2, 4), 16), b: parseInt(h.slice(4, 6), 16), a: 1 };
  }
  const fn = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*(?:,\s*([\d.]+)\s*)?\)$/.exec(s);
  if (fn) return { r: +fn[1], g: +fn[2], b: +fn[3], a: fn[4] === undefined ? 1 : +fn[4] };
  return null;
}

/** Flatten a translucent colour onto an opaque backdrop. */
export function composite(fg: Rgba, bg: Rgba): Rgba {
  const a = fg.a;
  return { r: fg.r * a + bg.r * (1 - a), g: fg.g * a + bg.g * (1 - a), b: fg.b * a + bg.b * (1 - a), a: 1 };
}

function channel(v: number): number {
  const c = v / 255;
  return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

export function luminance(c: Rgba): number {
  return 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b);
}

/** WCAG contrast ratio of fg over bg (1 to 21). A translucent fg is flattened onto bg first. */
export function contrastRatio(fg: Rgba, bg: Rgba): number {
  const f = fg.a < 1 ? composite(fg, bg) : fg;
  const l1 = luminance(f);
  const l2 = luminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

/** Custom properties declared in the body of one rule, by its exact selector text, searching from an offset (to reach inside an @media block). */
export function parseTokenBlock(css: string, selector: string, from = 0): Record<string, string> {
  const out: Record<string, string> = {};
  const start = css.indexOf(selector + ' {', from);
  if (start < 0) return out;
  const end = css.indexOf('}', start);
  const body = css.slice(start, end);
  for (const m of body.matchAll(/^\s*(--[\w-]+)\s*:\s*([^;]+);/gm)) out[m[1]] = m[2].trim();
  return out;
}
