import { useId } from 'react';
import { changeOAuth, type OAuthOption } from '../oauth';
import { type AuthType, type ConnectionSettings as Settings, emptySecret, type HeaderSetting } from '../settings';
import { OAuthFields } from './OAuthFields';
import { SecretFields } from './SecretFields';

interface Props {
  settings: Settings;
  onChange: (settings: Settings) => void;
  /** Whether secrets can come from the inspector's environment variables; a shared inspector says no. */
  envSecrets: boolean;
  /** Says where the headers go. */
  headersHelp: string;
  /** The ways to get an OAuth token the agent's card declares. */
  oauthOptions?: OAuthOption[];
}

const authLabels: Record<AuthType, string> = { none: 'None', bearer: 'Bearer token', basic: 'Basic', apiKey: 'API key', oauth2: 'OAuth 2.0' };

/** Auth and headers. Secrets never come back from the backend. */
export function Credentials({ settings, onChange, envSecrets, headersHelp, oauthOptions = [] }: Props) {
  const id = useId();
  const set = (change: Partial<Settings>) => onChange({ ...settings, ...change });
  const setHeader = (i: number, change: Partial<HeaderSetting>) =>
    set({ headers: settings.headers.map((h, j) => (j === i ? { ...h, ...change } : h)) });

  return (
    <>
      <div className="fields">
        <label htmlFor={`${id}-auth`}>Auth</label>
        <select
          id={`${id}-auth`}
          value={settings.authType}
          onChange={(e) => set({ authType: e.target.value as AuthType, secret: emptySecret, oauth: changeOAuth(settings.oauth, {}) })}
        >
          {(Object.keys(authLabels) as AuthType[]).map((t) => (
            <option key={t} value={t}>
              {authLabels[t]}
            </option>
          ))}
        </select>
        {settings.authType === 'basic' && (
          <>
            <label htmlFor={`${id}-user`}>Username</label>
            <input id={`${id}-user`} type="text" autoComplete="off" value={settings.username} onChange={(e) => set({ username: e.target.value })} />
          </>
        )}
        {settings.authType === 'apiKey' && (
          <>
            <label htmlFor={`${id}-header`}>Header</label>
            <input
              id={`${id}-header`}
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={settings.apiKeyHeader}
              onChange={(e) => set({ apiKeyHeader: e.target.value })}
            />
          </>
        )}
        {settings.authType !== 'none' && settings.authType !== 'oauth2' && (
          <SecretFields
            secret={settings.secret}
            onChange={(secret) => set({ secret })}
            envSecrets={envSecrets}
            sourceLabel={settings.authType === 'basic' ? 'Password from' : 'Secret from'}
            valueLabel="Value"
          />
        )}
      </div>
      {settings.authType === 'oauth2' && <OAuthFields settings={settings} onChange={onChange} envSecrets={envSecrets} options={oauthOptions} />}

      <h4 id={`${id}-headers`}>Headers</h4>
      <p className="help">{headersHelp}</p>
      {settings.headers.length > 0 && (
        <ul className="header-list" aria-labelledby={`${id}-headers`}>
          {settings.headers.map((h, i) => (
            <li key={i}>
              <input
                type="text"
                aria-label={`Header ${i + 1} name`}
                placeholder="Name"
                autoComplete="off"
                spellCheck={false}
                value={h.name}
                onChange={(e) => setHeader(i, { name: e.target.value })}
              />
              <input
                type={h.secret ? 'password' : 'text'}
                aria-label={`Header ${i + 1} value`}
                placeholder={h.lost ? 'Enter it again' : h.masked ? `Stored: ${h.masked}` : 'Value'}
                autoComplete="off"
                spellCheck={false}
                value={h.value}
                onChange={(e) => setHeader(i, { value: e.target.value })}
              />
              <label className="inline">
                <input
                  type="checkbox"
                  checked={h.secret}
                  onChange={(e) => setHeader(i, { secret: e.target.checked, ref: undefined, masked: undefined })}
                />
                Secret
              </label>
              <button
                type="button"
                className="icon-button"
                aria-label={`Remove header ${h.name || i + 1}`}
                onClick={() => set({ headers: settings.headers.filter((_, j) => j !== i) })}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      )}
      <button type="button" className="button button-quiet" onClick={() => set({ headers: [...settings.headers, { name: '', value: '', secret: false }] })}>
        Add header
      </button>
    </>
  );
}
