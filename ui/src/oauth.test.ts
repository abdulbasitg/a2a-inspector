import { describe, expect, it } from 'vitest';
import { createAgent } from './agents';
import { agentsFromStored, toCatalog } from './catalog';
import { changeOAuth, defaultOAuth, needsToken, oauthOptions, oauthTokenRequest, settingsAfterToken } from './oauth';
import { type ConnectionSettings, credentialsProblem, defaultSettings, settingsAfterSessionLoss, settingsRequest } from './settings';

const token = { ref: 'oauth-1', masked: '••••0001', renewable: true };
const settings: ConnectionSettings = {
  ...defaultSettings,
  authType: 'oauth2',
  secret: { source: 'value', value: 's3cret' },
  oauth: { ...defaultOAuth, grant: 'clientCredentials', tokenUrl: ' https://as.example.com/token ', clientId: 'robot', scopes: 'a  b', audience: 'api' },
};

describe('oauthOptions', () => {
  const flows = {
    authorizationCode: { authorizationUrl: 'https://as/authorize', tokenUrl: 'https://as/token', scopes: { read: '', write: '' } },
    clientCredentials: { tokenUrl: 'https://as/token', scopes: { read: '' } },
    implicit: {},
  };

  it('reads the flows of a v1.0 card, with the scopes it requires', () => {
    const card = {
      securitySchemes: {
        corp: { oauth2SecurityScheme: { flows } },
        google: { openIdConnectSecurityScheme: { openIdConnectUrl: 'https://id/.well-known/openid-configuration' } },
        key: { apiKeySecurityScheme: { name: 'X-Key', location: 'header' } },
      },
      securityRequirements: [{ schemes: { corp: { list: ['read'] } } }],
    };
    expect(oauthOptions(card, '1.0')).toEqual([
      { label: 'corp (authorization code)', settings: { grant: 'authorizationCode', issuer: '', authorizationUrl: 'https://as/authorize', tokenUrl: 'https://as/token', scopes: 'read' } },
      { label: 'corp (client credentials)', settings: { grant: 'clientCredentials', issuer: '', authorizationUrl: '', tokenUrl: 'https://as/token', scopes: 'read' } },
      { label: 'google', settings: { issuer: 'https://id/.well-known/openid-configuration', authorizationUrl: '', tokenUrl: '', scopes: 'openid' } },
    ]);
  });

  it('reads the flows of a v0.3 card, with all their scopes when it requires none', () => {
    const card = { securitySchemes: { corp: { type: 'oauth2', flows }, oidc: { type: 'openIdConnect', openIdConnectUrl: 'https://id' } } };
    expect(oauthOptions(card, '0.3').map((o) => [o.label, o.settings.scopes])).toEqual([
      ['corp (authorization code)', 'read write'],
      ['corp (client credentials)', 'read'],
      ['oidc', 'openid'],
    ]);
  });

  it('copes with broken cards', () => {
    expect(oauthOptions({ securitySchemes: { a: null, b: { oauth2SecurityScheme: { flows: 3 } } } }, '1.0')).toEqual([]);
  });
});

describe('OAuth settings', () => {
  it('ask for a token and use its reference', () => {
    expect(oauthTokenRequest(settings)).toEqual({
      grant: 'clientCredentials',
      tokenUrl: 'https://as.example.com/token',
      clientId: 'robot',
      clientSecret: { value: 's3cret' },
      scopes: ['a', 'b'],
      audience: 'api',
    });
    expect(needsToken(settings)).toBe(true);
    expect(credentialsProblem(settings)).toMatch(/Get an OAuth token/);
    expect(settingsRequest(settings)).toEqual({});

    const after = settingsAfterToken(settings, { ...token, status: 'ready', clientSecret: { ref: 'sec-1', masked: '••••' } });
    expect(after.secret).toMatchObject({ value: '', ref: 'sec-1' });
    expect(settingsRequest(after)).toEqual({ auth: { oauth2: { token: 'oauth-1' } } });
    expect(oauthTokenRequest(after).clientSecret).toEqual({ ref: 'sec-1' });
    expect(changeOAuth(after.oauth, { scopes: 'c' }).token).toBeUndefined();
    expect(needsToken(settingsAfterSessionLoss(after))).toBe(true);
  });

  it('are saved without the token and the secret', () => {
    const agent = createAgent('1', {
      kind: 'card',
      url: 'https://agent.example.com',
      settings: { ...settings, secret: { source: 'value', value: 's3cret', ref: 'sec-1' }, oauth: { ...settings.oauth, token } },
    });
    const saved = toCatalog([agent], { envSecrets: true });
    expect(JSON.stringify(saved)).not.toMatch(/s3cret|sec-1|oauth-1|0001/);
    const [read] = agentsFromStored(saved, { envSecrets: true, id: () => '2' });
    expect(read?.settings).toMatchObject({
      authType: 'oauth2',
      secret: { value: '', lost: true },
      oauth: { grant: 'clientCredentials', tokenUrl: 'https://as.example.com/token', clientId: 'robot', scopes: 'a  b', audience: 'api' },
    });

    const publicClient = createAgent('1', { kind: 'card', url: 'https://agent.example.com', settings: { ...settings, secret: { source: 'value', value: '' } } });
    const [again] = agentsFromStored(toCatalog([publicClient], { envSecrets: true }), { envSecrets: true, id: () => '2' });
    expect(again?.settings.secret.lost).toBeUndefined();
  });
});
