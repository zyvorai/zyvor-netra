// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useEffect, useState } from 'react';
import { api } from '../../api';
import { noAgentsReporting, type FleetCount } from '../../lib/agentsBanner';
import type { Page } from '../../lib/navGroups';

const KEY = 'netra-no-agents-dismissed';
const read = () => {
  try {
    return sessionStorage.getItem(KEY) === '1';
  } catch {
    return false;
  }
};

/**
 * First-run guidance. With no node agent reporting, most pages show empty tables and zeros that
 * look like "all quiet". This says why, and what to do, once, above whatever page is open.
 */
export default function NoAgentsBanner({ page, onGo }: { page: Page; onGo: (p: Page) => void }) {
  const [fleet, setFleet] = useState<FleetCount>();
  const [hidden, setHidden] = useState(read);
  useEffect(() => {
    let alive = true;
    const load = () =>
      api<FleetCount>('/api/v1/fleet')
        .then((f) => alive && setFleet(f))
        .catch(() => undefined);
    load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  if (hidden || !noAgentsReporting(fleet)) return null;
  return (
    <section className="first-run" aria-label="No node agents">
      <div>
        <h2>No node agents are reporting yet.</h2>
        <p>
          Netra’s pages are built from reports sent by the node agent (a DaemonSet). Until one reports, tables are empty and counters read zero, which
          is not the same as a quiet network. Install the agent with <code>helm upgrade --install netra ./helm/netra</code> (see QUICKSTART), then
          watch it appear under Fleet.
        </p>
      </div>
      <div className="ui-actions">
        {page !== 'fleet' && (
          <button type="button" className="primary" onClick={() => onGo('fleet')}>
            Open Fleet
          </button>
        )}
        <button
          type="button"
          className="btn-secondary"
          onClick={() => {
            try {
              sessionStorage.setItem(KEY, '1');
            } catch {
              /* private mode: hide for now only */
            }
            setHidden(true);
          }}
        >
          Hide for this session
        </button>
      </div>
    </section>
  );
}
