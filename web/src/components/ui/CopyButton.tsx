// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useState } from 'react';
import { copyText } from '../../lib/toast';

/** A small "copy" control for ids, addresses and hashes that are truncated or hard to select. */
export default function CopyButton({ value, label = 'value' }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  if (!value) return null;
  return (
    <button
      type="button"
      className="copy-btn"
      title={`Copy ${label}`}
      aria-label={`Copy ${label}`}
      onClick={async () => {
        if (await copyText(value, label)) {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        }
      }}
    >
      {done ? 'Copied' : 'Copy'}
    </button>
  );
}

/** A value that may be cut off by its column: full text on hover, one click to copy. */
export function CopyValue({ value, label = 'value' }: { value?: string; label?: string }) {
  if (!value) return <>—</>;
  return (
    <span className="copy-value">
      <code title={value}>{value}</code>
      <CopyButton value={value} label={label} />
    </span>
  );
}
