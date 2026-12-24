import { useEffect, useId, useRef, useState } from 'react';
import { api } from '../api/client';
import type { OAuthGrant } from '../api/types';
import { changeOAuth, needsToken, type OAuthOption, oauthRedirectUrl, type OAuthSettings, oauthTokenRequest, settingsAfterToken } from '../oauth';
import { type ConnectionSettings as Settings, emptySecret } from '../settings';
import { SecretFields } from './SecretFields';

interface Props {
  settings: Settings;
  onChange: (settings: Settings) => void;
  envSecrets: boolean;
  /** The ways to get a token the agent's card declares. */
  options: OAuthOption[];
}

const pollInterval = 1000;

const message = (err: unknown) => (err instanceof Error ? err.message : String(err));

/** How to get an OAuth 2.0 token, and the token there is. */
export function OAuthFields({ settings, onChange, envSecrets, options }: Props) {
  const id = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [signInUrl, setSignInUrl] = useState('');
  const oauth = settings.oauth;
  const code = oauth.grant === 'authorizationCode';
  const set = (change: Partial<OAuthSettings>) => onChange({ ...settings, oauth: changeOAuth(oauth, change) });

  // Answers arrive after the user may have changed something, or picked another agent.
  const latest = useRef({ settings, onChange });
  useEffect(() => {
    latest.current = { settings, onChange };
  });
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const current = (before: Settings) => mounted.current && latest.current.settings === before;

  // Waits for the user to complete the sign-in in the other window.
  const { pending } = oauth;
  useEffect(() => {
    if (!pending) return;
    let stopped = false;
    let timer: number | undefined;
    const poll = async () => {
      let failure: string;
      try {
        const view = await api.oauthToken(pending);
        if (stopped) return;
        if (view.status === 'pending') {
          timer = window.setTimeout(() => void poll(), pollInterval);
          return;
        }
        failure = view.error ?? '';
        latest.current.onChange(settingsAfterToken(latest.current.settings, view));
      } catch (err) {
        if (stopped) return;
        failure = message(err);
        latest.current.onChange({ ...latest.current.settings, oauth: { ...latest.current.settings.oauth, pending: undefined } });
      }
      setError(failure);
      setSignInUrl('');
    };
    timer = window.setTimeout(() => void poll(), pollInterval);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [pending]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await action();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  const discover = (from: Settings) =>
    run(async () => {
      const found = await api.discoverOAuth(from.oauth.issuer.trim());
      if (!current(from)) return;
      onChange({
        ...from,
        oauth: changeOAuth(from.oauth, { authorizationUrl: found.authorizationUrl ?? from.oauth.authorizationUrl, tokenUrl: found.tokenUrl }),
      });
    });

  function pick(option: OAuthOption) {
    // The secret was entered for another server; it isn't sent to the one the card names.
    const next = { ...settings, secret: emptySecret, oauth: changeOAuth(oauth, option.settings) };
    latest.current.settings = next;
    onChange(next);
    if (next.oauth.issuer && !next.oauth.tokenUrl) void discover(next);
    else setError('');
  }

  function getToken() {
    // Opened right away, on the click, or browsers block it.
    const popup = code ? window.open('about:blank', '_blank', 'popup,width=520,height=720') : null;
    void run(async () => {
      try {
        const view = await api.getOAuthToken(oauthTokenRequest(settings));
        if (!current(settings)) {
          popup?.close();
          return;
        }
        onChange(settingsAfterToken(settings, view));
        setSignInUrl(view.authorizationUrl ?? '');
        if (view.authorizationUrl && popup) popup.location.href = view.authorizationUrl;
      } catch (err) {
        popup?.close();
        throw err;
      }
    });
  }

  const field = (name: 'authorizationUrl' | 'tokenUrl' | 'clientId' | 'scopes' | 'audience' | 'resource', label: string, placeholder = '') => (
    <>
      <label htmlFor={`${id}-${name}`}>{label}</label>
      <input
        id={`${id}-${name}`}
        type="text"
        autoComplete="off"
        spellCheck={false}
        placeholder={placeholder}
        value={oauth[name]}
        onChange={(e) => set({ [name]: e.target.value })}
      />
    </>
  );

  const incomplete = !oauth.clientId.trim() || !oauth.tokenUrl.trim() || (code && !oauth.authorizationUrl.trim());

  return (
    <div className="oauth">
      {options.length > 0 && (
        <div className="oauth-options" role="group" aria-label="From the agent's card">
          <span className="faint small">From the card:</span>
          {options.map((o) => (
            <button key={o.label} type="button" className="button button-quiet" disabled={busy} onClick={() => pick(o)}>
              {o.label}
            </button>
          ))}
        </div>
      )}
      <div className="fields">
        <label htmlFor={`${id}-grant`}>Grant</label>
        <select id={`${id}-grant`} value={oauth.grant} onChange={(e) => set({ grant: e.target.value as OAuthGrant })}>
          <option value="authorizationCode">Authorization code with PKCE</option>
          <option value="clientCredentials">Client credentials</option>
        </select>
        <label htmlFor={`${id}-issuer`}>Issuer</label>
        <div className="row">
          <input
            id={`${id}-issuer`}
            type="text"
            autoComplete="off"
            spellCheck={false}
            placeholder="Issuer or metadata URL, to fill in the endpoints"
            value={oauth.issuer}
            onChange={(e) => set({ issuer: e.target.value })}
          />
          <button type="button" className="button button-quiet" disabled={busy || !oauth.issuer.trim()} onClick={() => void discover(settings)}>
            Discover
          </button>
        </div>
        {code && field('authorizationUrl', 'Authorization URL')}
        {field('tokenUrl', 'Token URL')}
        {field('clientId', 'Client ID')}
        <SecretFields
          secret={settings.secret}
          onChange={(secret) => onChange({ ...settings, secret, oauth: changeOAuth(oauth, {}) })}
          envSecrets={envSecrets}
          sourceLabel="Client secret from"
          valueLabel="Client secret"
          placeholder={code ? 'Empty for a public client' : ''}
        />
        <label htmlFor={`${id}-client-auth`}>Client auth</label>
        <select id={`${id}-client-auth`} value={oauth.clientAuth} onChange={(e) => set({ clientAuth: e.target.value as OAuthSettings['clientAuth'] })}>
          <option value="">Detect</option>
          <option value="basic">HTTP Basic header</option>
          <option value="post">Request body</option>
        </select>
        {field('scopes', 'Scopes', 'Separated by spaces')}
        {field('audience', 'Audience', 'Optional')}
        {field('resource', 'Resource', 'Optional, RFC 8707')}
      </div>
      {code && (
        <p className="help">
          Register this redirect URL for the client: <code className="break">{oauthRedirectUrl()}</code>
        </p>
      )}
      <div className="oauth-actions">
        <button type="button" className="button" disabled={busy || incomplete} onClick={getToken}>
          {oauth.token ? 'Get a new token' : code ? 'Sign in' : 'Get token'}
        </button>
        {pending && (
          <button type="button" className="button button-quiet" onClick={() => set({})}>
            Cancel
          </button>
        )}
        <span role="status" className="small faint break">
          {oauth.token ? (
            <>
              {/* The backend renews tokens on its own, so the first one's end and expiry would soon be wrong. */}
              {oauth.token.expiresAt && oauth.token.renewable
                ? 'Token ready, renewed automatically.'
                : `Token ${oauth.token.masked ?? 'ready'}${oauth.token.expiresAt ? `, expires ${new Date(oauth.token.expiresAt).toLocaleTimeString()}` : ''}.`}
              {oauth.token.scope && ` Scopes: ${oauth.token.scope}`}
            </>
          ) : pending ? (
            <>
              Waiting for you to sign in in the other window.{' '}
              {signInUrl && (
                <a href={signInUrl} target="_blank" rel="noreferrer">
                  Open it again
                </a>
              )}
            </>
          ) : (
            needsToken(settings) && 'No token yet.'
          )}
        </span>
      </div>
      {error && (
        <p role="alert" className="error-text small break">
          {error}
        </p>
      )}
    </div>
  );
}
