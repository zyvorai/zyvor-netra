// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { ReactNode } from 'react';
import '../../styles/states.css';

type EmptyStateProps = {
  /** What this list shows. */
  what: string;
  /** Why it is empty right now. */
  why: string;
  /** The one setting or action that fills it. Only pass a verified one. */
  action?: ReactNode;
};

/** Text-first empty state: what it shows, why it is empty, how to fill it. */
export default function EmptyState({ what, why, action }: EmptyStateProps) {
  return (
    <div className="kit-empty">
      <p className="kit-empty__what">{what}</p>
      <p className="kit-empty__why">{why}</p>
      {action && <p className="kit-empty__action">{action}</p>}
    </div>
  );
}
