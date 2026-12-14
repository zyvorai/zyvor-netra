// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import '../../styles/states.css';
import { collectingDetail, type Collecting } from '../../lib/pageState';

/** One page-level notice that replaces a "warming up" line in every card. */
export default function CollectingBanner({ state }: { state: Collecting }) {
  if (!state.collecting) return null;
  return (
    <div className="kit-collecting span3" role="status" aria-live="polite">
      <b>Collecting data</b>
      <span>{collectingDetail(state)}</span>
    </div>
  );
}
