// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import '../../styles/states.css';

type SkeletonProps = { width?: number | string; height?: number | string; className?: string };

/** A shimmer block that reserves its final size so nothing jumps on load. */
export function Skeleton({ width = '100%', height = 16, className }: SkeletonProps) {
  return <span className={['kit-skel', className].filter(Boolean).join(' ')} style={{ width, height }} aria-hidden="true" />;
}

type SkeletonRowsProps = { rows?: number; rowHeight?: number; label?: string };

/** Placeholder for a list region: announces once, hides the blocks from AT. */
export function SkeletonRows({ rows = 3, rowHeight = 44, label = 'Loading' }: SkeletonRowsProps) {
  return (
    <div className="kit-skel-rows" role="status" aria-busy="true" aria-live="polite">
      <span className="kit-sr-only">{label}…</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} height={rowHeight} />
      ))}
    </div>
  );
}
