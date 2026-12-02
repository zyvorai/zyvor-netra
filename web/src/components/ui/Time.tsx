// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useState } from 'react';
import { absoluteTime, relativeTime, toDate } from '../../lib/time';

/** Relative time ("5m ago") for scanning; the exact time and zone on hover and for assistive tech. */
export default function Time({ value }: { value?: string | number | Date | null }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);
  const d = toDate(value);
  if (!d) return <>—</>;
  return (
    <time dateTime={d.toISOString()} title={absoluteTime(d)}>
      {relativeTime(d, now)}
    </time>
  );
}
