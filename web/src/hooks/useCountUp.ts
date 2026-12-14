import { useEffect, useRef, useState } from 'react';

const PREFERS_REDUCED_MOTION =
  typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
    : false;

/**
 * Where a count-up should start: the value on screen right now, or null when
 * the screen already shows the target. Starting from the last *finished*
 * value instead would, when a new target arrives mid-animation, jump the
 * number backwards, and when the new target equals the last finished value
 * would skip the animation and leave the half-way figure up for good.
 */
export function countUpStart(displayed: number, target: number): number | null {
  if (displayed === target || !Number.isFinite(displayed)) return null;
  // First real value after a loading zero: show it, do not count up from 0
  // (that flashed half-way figures like 6.2 for a tile that settles at 17).
  if (displayed === 0) return null;
  // A live number that moved by under 2% just ticks to the new value; rolling
  // every digit on each refresh makes a busy dashboard shimmer.
  const scale = Math.max(Math.abs(displayed), Math.abs(target));
  if (Math.abs(target - displayed) / scale < 0.02) return null;
  return displayed;
}

/**
 * Animates a numeric metric tile's displayed value from its previous value
 * up (or down) to `target` over `duration`ms via requestAnimationFrame,
 * rather than snapping instantly on every refresh. Non-finite/NaN targets
 * (e.g. still-loading data) pass through unanimated. Skips the animation
 * entirely under prefers-reduced-motion.
 */
export function useCountUp(target: number, duration = 600): number {
  const [value, setValue] = useState(target);
  const fromRef = useRef(target);
  const shownRef = useRef(target);
  const frameRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    if (!Number.isFinite(target)) {
      shownRef.current = target;
      setValue(target);
      return;
    }
    if (PREFERS_REDUCED_MOTION) {
      fromRef.current = target;
      shownRef.current = target;
      setValue(target);
      return;
    }
    const from = countUpStart(shownRef.current, target);
    if (from === null) {
      if (shownRef.current !== target) {
        shownRef.current = target;
        setValue(target);
      }
      return;
    }
    const start = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      const next = from + (target - from) * eased;
      shownRef.current = next;
      setValue(next);
      if (t < 1) {
        frameRef.current = requestAnimationFrame(tick);
      } else {
        fromRef.current = target;
      }
    };
    frameRef.current = requestAnimationFrame(tick);
    return () => {
      if (frameRef.current) cancelAnimationFrame(frameRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, duration]);

  return value;
}
