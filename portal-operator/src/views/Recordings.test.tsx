import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

// The component imports lib/api → lib/api pulls the OIDC client (which reads
// window at module scope). Mocking API keeps the test DOM-free so it runs in
// vitest's node environment without adding jsdom.
vi.mock('../lib/api', () => ({
  ApiError: class ApiError extends Error {},
  operatorFetch: vi.fn(),
  operatorFetchEnvelope: vi.fn(async () => ({ data: [], nextToken: '' })),
}));

import Recordings from './Recordings';

describe('Recordings view', () => {
  it('renders the panel, the four filters and the loading state', () => {
    const html = renderToStaticMarkup(<Recordings />);

    expect(html).toContain('id="view-recordings"');
    expect(html).toContain('Enregistrements de session');
    expect(html).toContain('id="recordings-filter-user"');
    expect(html).toContain('id="recordings-filter-session"');
    expect(html).toContain('id="recordings-filter-from"');
    expect(html).toContain('id="recordings-filter-to"');
    expect(html).toContain('Chargement');
    // The SNDS §7 notice is part of the operator-facing contract.
    expect(html).toContain('journalisés');
  });

  it('renders no table, no player and no pagination action before any row is loaded', () => {
    const html = renderToStaticMarkup(<Recordings />);

    expect(html).not.toContain('<table');
    expect(html).not.toContain('id="recordings-player"');
    expect(html).not.toContain('Charger plus');
  });
});
