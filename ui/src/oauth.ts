import type { OAuthGrant, OAuthTokenRequest, OAuthTokenView, ProtocolVersion } from './api/types';
import { asObject, asObjects, asString, asStrings, type JSONObject } from './card';
import type { ConnectionSettings } from './settings';

/** A token the backend got; the token itself never comes to the UI. */
export interface OAuthToken {
  ref: string;
  masked?: string;
  expiresAt?: string;
  scope?: string;
  renewable: boolean;
}

/** How to get an OAuth token. The client secret is the settings' own secret. */
export interface OAuthSettings {
  grant: OAuthGrant;
  /** An issuer or metadata URL to discover the endpoints from. */
  issuer: string;
  authorizationUrl: string;
  tokenUrl: string;
  clientId: string;
  clientAuth: '' | 'basic' | 'post';
  /** Separated by spaces. */
  scopes: string;
  audience: string;
  resource: string;
  /** The sign-in the user has to complete. */
  pending?: string;
  token?: OAuthToken;
}

export const defaultOAuth: OAuthSettings = {
  grant: 'authorizationCode',
  issuer: '',
  authorizationUrl: '',
  tokenUrl: '',
  clientId: '',
  clientAuth: '',
  scopes: '',
  audience: '',
  resource: '',
};

/** The fields that are saved with an agent: everything but tokens. */
export const oauthTextFields = ['issuer', 'authorizationUrl', 'tokenUrl', 'clientId', 'scopes', 'audience', 'resource'] as const;

/** Where authorization servers redirect to; users register it for their client. */
export const oauthRedirectUrl = () => `${window.location.origin}/oauth/callback`;

/** Changes how to get a token, which drops the one there is. */
export function changeOAuth(s: OAuthSettings, change: Partial<OAuthSettings>): OAuthSettings {
  return { ...s, ...change, pending: undefined, token: undefined };
}

export function oauthTokenRequest(s: ConnectionSettings): OAuthTokenRequest {
  const o = s.oauth;
  const { value, ref, source } = s.secret;
  const optional = Object.fromEntries((['audience', 'resource'] as const).map((k) => [k, o[k].trim()]).filter(([, v]) => v));
  return {
    grant: o.grant,
    tokenUrl: o.tokenUrl.trim(),
    clientId: o.clientId.trim(),
    scopes: o.scopes.split(/[\s,]+/).filter(Boolean),
    ...(o.grant === 'authorizationCode' ? { authorizationUrl: o.authorizationUrl.trim() } : {}),
    ...(value ? { clientSecret: source === 'env' ? { envVar: value.trim() } : { value } } : ref ? { clientSecret: { ref } } : {}),
    ...(o.clientAuth ? { clientAuth: o.clientAuth } : {}),
    ...optional,
  };
}

/** The settings after the backend started or finished getting a token. It keeps the client secret. */
export function settingsAfterToken(s: ConnectionSettings, view: OAuthTokenView): ConnectionSettings {
  const { ref, status, masked, expiresAt, scope, renewable, clientSecret } = view;
  const oauth: OAuthSettings = {
    ...s.oauth,
    pending: status === 'pending' ? ref : undefined,
    token: status === 'ready' ? { ref, masked, expiresAt, scope, renewable } : undefined,
  };
  const secret = clientSecret
    ? { ...s.secret, value: s.secret.source === 'env' ? s.secret.value : '', ref: clientSecret.ref, masked: clientSecret.masked, lost: undefined }
    : s.secret;
  return { ...s, oauth, secret };
}

/** Whether the settings use OAuth without a token yet. */
export const needsToken = (s: ConnectionSettings) => s.authType === 'oauth2' && !s.oauth.token;

/** A way to get a token that an agent card declares. */
export interface OAuthOption {
  label: string;
  settings: Partial<OAuthSettings>;
}

/** The scopes the card's security requirements ask of a scheme, in either card version. */
function requiredScopes(card: JSONObject, name: string): string[] {
  const v1 = asObjects(card.securityRequirements).map((r) => asStrings(asObject(asObject(r.schemes)[name]).list));
  const v03 = asObjects(card.security).map((r) => asStrings(r[name]));
  return [...new Set([...v1, ...v03].flat())];
}

/** The ways to get a token from a card's OAuth 2.0 and OpenID Connect security schemes. */
export function oauthOptions(raw: unknown, version: ProtocolVersion): OAuthOption[] {
  const card = asObject(raw);
  return Object.entries(asObject(card.securitySchemes)).flatMap(([name, value]): OAuthOption[] => {
    const scheme = asObject(value);
    const oauth = version === '1.0' ? asObject(scheme.oauth2SecurityScheme) : scheme.type === 'oauth2' ? scheme : {};
    const oidc = version === '1.0' ? asObject(scheme.openIdConnectSecurityScheme) : scheme.type === 'openIdConnect' ? scheme : {};
    const required = requiredScopes(card, name);
    const issuer = asString(oidc.openIdConnectUrl) ?? asString(oauth.oauth2MetadataUrl) ?? '';
    const flows = asObject(oauth.flows);
    const options = (
      [
        ['authorizationCode', 'authorization code'],
        ['clientCredentials', 'client credentials'],
      ] as const
    )
      .filter(([grant]) => flows[grant] !== undefined)
      .map(([grant, label]) => {
        const flow = asObject(flows[grant]);
        const scopes = required.length ? required : Object.keys(asObject(flow.scopes));
        return {
          label: `${name} (${label})`,
          settings: { grant, issuer, authorizationUrl: asString(flow.authorizationUrl) ?? '', tokenUrl: asString(flow.tokenUrl) ?? '', scopes: scopes.join(' ') },
        };
      });
    if (options.length || !issuer) return options;
    const scopes = required.length ? required : oidc.openIdConnectUrl ? ['openid'] : [];
    return [{ label: name, settings: { issuer, authorizationUrl: '', tokenUrl: '', scopes: scopes.join(' ') } }];
  });
}
