// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/**
 * A failed load, in the page where the data would be. Says what failed, and (for the gateway
 * statuses a controller without a cluster answers) what that means; `onRetry` adds a button.
 */
export default function ErrorNote({ error, onRetry }: { error?: string | null; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div className="warning error-note" role="alert">
      <span>{error}</span>
      {onRetry && (
        <button type="button" className="btn-secondary" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}
