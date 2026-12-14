import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import LeaseClock from './LeaseClock';
import DenyCensus from './DenyCensus';
import NamespaceDrift from './NamespaceDrift';
import ExeHashDrift from './ExeHashDrift';

// Static markup is the state before any response: nothing is known yet, so a card must not
// announce an all-clear or a zero (the same wording was also shown when the request failed).
describe('cards do not claim an empty state before they have data', () => {
  it('lease clock', () => {
    const html = renderToStaticMarkup(<LeaseClock />);
    expect(html).not.toContain('No enforce lease');
    expect(html).not.toContain('Observe-only');
  });
  it('deny census', () => {
    const html = renderToStaticMarkup(<DenyCensus />);
    expect(html).not.toContain('0 deny entries');
  });
  it('namespace drift', () => {
    expect(renderToStaticMarkup(<NamespaceDrift />)).not.toContain('No namespace drift observed');
  });
  it('exe-hash drift', () => {
    expect(renderToStaticMarkup(<ExeHashDrift />)).not.toContain('No executable-content drift observed');
  });
});
