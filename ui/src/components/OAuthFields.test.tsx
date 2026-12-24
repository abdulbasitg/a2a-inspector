import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { defaultOAuth, type OAuthOption } from '../oauth';
import { type ConnectionSettings, defaultSettings } from '../settings';
import { OAuthFields } from './OAuthFields';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function open(oauth: Partial<ConnectionSettings['oauth']>, routes: Record<string, () => Response>, options: OAuthOption[] = []) {
  const fetch = vi.fn<typeof window.fetch>((url) => {
    const route = routes[url as string];
    return Promise.resolve(route ? route() : json({ error: { message: `no route ${url as string}` } }, 404));
  });
  vi.stubGlobal('fetch', fetch);
  function Form() {
    const [settings, setSettings] = useState<ConnectionSettings>({ ...defaultSettings, authType: 'oauth2', oauth: { ...defaultOAuth, ...oauth } });
    return <OAuthFields settings={settings} onChange={setSettings} envSecrets options={options} />;
  }
  render(<Form />);
  return { fetch, user: userEvent.setup() };
}

const sent = (fetch: ReturnType<typeof open>['fetch'], n = 0) => JSON.parse(fetch.mock.calls[n]![1]!.body as string) as unknown;

describe('OAuthFields', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('gets a token with client credentials, and drops it when the settings change', async () => {
    const { fetch, user } = open(
      { grant: 'clientCredentials', tokenUrl: 'https://as/token', clientId: 'robot' },
      { '/api/oauth/tokens': () => json({ ref: 'oauth-1', status: 'ready', masked: '••••0001', expiresAt: '2030-01-01T00:00:00Z', renewable: true, scope: 'a', clientSecret: { ref: 'sec-1', masked: '••••' } }, 201) },
    );
    await user.type(screen.getByLabelText('Client secret'), 's3cret');
    await user.click(screen.getByRole('button', { name: 'Get token' }));
    expect(await screen.findByText(/Token ready, renewed automatically/)).toHaveTextContent('Scopes: a');
    expect(sent(fetch)).toMatchObject({ grant: 'clientCredentials', clientSecret: { value: 's3cret' } });
    expect(screen.getByLabelText('Client secret')).toHaveValue('');
    await user.type(screen.getByLabelText('Scopes'), 'b');
    expect(screen.getByText('No token yet.')).toBeInTheDocument();
  });

  it('signs in in a popup and waits for it', async () => {
    let status = 'pending';
    const view = () => json({ ref: 'oauth-1', status, masked: '••••0001', renewable: false, authorizationUrl: 'https://as/authorize?state=x' });
    const popup = { location: { href: '' }, close: vi.fn() };
    const openWindow = vi.fn(() => popup);
    const { user } = open(
      { authorizationUrl: 'https://as/authorize', tokenUrl: 'https://as/token', clientId: 'public' },
      { '/api/oauth/tokens': view, '/api/oauth/tokens/oauth-1': view },
    );
    vi.stubGlobal('open', openWindow);
    expect(screen.getByText(`${window.location.origin}/oauth/callback`)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await screen.findByText(/Waiting for you to sign in/);
    expect(popup.location.href).toBe('https://as/authorize?state=x');
    status = 'ready';
    expect(await screen.findByText(/Token ••••0001/, undefined, { timeout: 3000 })).toBeInTheDocument();
  });

  it('shows why a sign-in failed', async () => {
    const { user } = open(
      { authorizationUrl: 'https://as/authorize', tokenUrl: 'https://as/token', clientId: 'public' },
      {
        '/api/oauth/tokens': () => json({ ref: 'oauth-1', status: 'pending', renewable: false, authorizationUrl: 'https://as/authorize' }),
        '/api/oauth/tokens/oauth-1': () => json({ ref: 'oauth-1', status: 'failed', error: 'access_denied', renewable: false }),
      },
    );
    vi.stubGlobal('open', () => null);
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('link', { name: 'Open it again' })).toHaveAttribute('href', 'https://as/authorize');
    expect(await screen.findByRole('alert', undefined, { timeout: 3000 })).toHaveTextContent('access_denied');
    expect(screen.getByText('No token yet.')).toBeInTheDocument();
  });

  it('fills in what the card declares, discovers the endpoints and forgets the secret', async () => {
    const { fetch, user } = open({}, { '/api/oauth/discover': () => json({ metadataUrl: 'x', authorizationUrl: 'https://id/authorize', tokenUrl: 'https://id/token', scopes: [] }) }, [
      { label: 'corp', settings: { issuer: 'https://id', authorizationUrl: '', tokenUrl: '', scopes: 'openid' } },
    ]);
    await user.type(screen.getByLabelText('Client secret'), 'for-another-server');
    await user.click(screen.getByRole('button', { name: 'corp' }));
    await waitFor(() => expect(screen.getByLabelText('Token URL')).toHaveValue('https://id/token'));
    expect(sent(fetch)).toEqual({ url: 'https://id' });
    expect(screen.getByLabelText('Scopes')).toHaveValue('openid');
    expect(screen.getByLabelText('Client secret')).toHaveValue('');
  });
});
