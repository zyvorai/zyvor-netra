// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { copyText } from '../../lib/toast';

type State = { error: Error | null };

/** A page that throws while rendering shows what happened and how to recover, not a blank screen. */
export default class ErrorBoundary extends Component<{ children: ReactNode; pageLabel?: string }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('page crashed', error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const details = `${error.name}: ${error.message}\n${error.stack || ''}`;
    return (
      <section className="card crash-card" role="alert">
        <h2 className="card-title">{this.props.pageLabel ? `${this.props.pageLabel} could not be shown` : 'This page could not be shown'}</h2>
        <p>
          Something in the page failed while drawing it. Your data and the controller are not affected. Reload the page; if it comes back, copy
          the details and include them in the report.
        </p>
        <div className="ui-actions">
          <button type="button" className="primary" onClick={() => this.setState({ error: null })}>
            Try again
          </button>
          <button type="button" onClick={() => window.location.reload()}>
            Reload the console
          </button>
          <button type="button" className="btn-secondary" onClick={() => void copyText(details, 'Error details')}>
            Copy details
          </button>
        </div>
      </section>
    );
  }
}
