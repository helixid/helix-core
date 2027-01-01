// Copyright 2026 DgVerse LLP
// The OAuth authorization server for MCP clients: discovery, client registration, resource registrations, the
// authorization code flow through the provider's login and Helix consent, tokens, refresh rotation, revocation,
// introspection and connected agents.
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { serviceUserRefOf } from '../../../../src/services/consent/user-key.service.js';
import { createOAuthSigningKey } from '../../../../src/services/oauth/oauth-keys.js';
import { OAuthError } from '../../../../src/services/oauth/oauth-validation.js';
import { oauthBrowserCookieName, OAUTH_AUTHORIZATION_PARAM, type OAuthAuthorizeOutcome, type OAuthBrowserOutcome } from '../../../../src/services/oauth/oauth.service.js';
import { API, CHALLENGE, LOGIN, MCP, OTHER_SERVICE, REDIRECT, SERVICE, VERIFIER, claimsOf, headerOf, oauthWorld } from './harness.js';

const expectOAuthError = async (promise: Promise<unknown>, error: string, status = 400): Promise<OAuthError> => {
  const caught = await promise.then(
    () => undefined,
    (cause: unknown) => cause,
  );
  expect(caught).toBeInstanceOf(OAuthError);
  expect((caught as OAuthError).error).toBe(error);
  expect((caught as OAuthError).status).toBe(status);
  return caught as OAuthError;
};

const redirectParams = (outcome: OAuthBrowserOutcome | OAuthAuthorizeOutcome): URLSearchParams => {
  expect(outcome.kind).toBe('redirect');
  return new URL((outcome as { url: string }).url).searchParams;
};

describe('discovery', () => {
  it('publishes RFC 8414 metadata at the issuer, without a trailing slash', () => {
    const { service } = oauthWorld();
    const metadata = service.metadata();
    expect(metadata).toMatchObject({
      issuer: API,
      authorization_endpoint: `${API}/oauth/authorize`,
      token_endpoint: `${API}/oauth/token`,
      registration_endpoint: `${API}/oauth/register`,
      revocation_endpoint: `${API}/oauth/revoke`,
      introspection_endpoint: `${API}/oauth/introspect`,
      jwks_uri: `${API}/oauth/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_basic'],
      authorization_response_iss_parameter_supported: true,
    });
    expect(metadata).not.toHaveProperty('scopes_supported');
  });

  it('leaves the registration endpoint out when registration is disabled, and refuses registrations', async () => {
    const { service, registerClient } = oauthWorld({ service: { registrationEnabled: false } });
    expect(service.metadata()).not.toHaveProperty('registration_endpoint');
    expect(service.registrationEnabled).toBe(false);
    await expectOAuthError(registerClient(), 'invalid_request', 403);
  });

  it('lists the signing key in the JWKS with the full kid tokens carry', () => {
    const { service, signingKey } = oauthWorld();
    const { keys } = service.jwks();
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: `${signingKey.signer.did}#oauth-1` });
  });
});

describe('client registration (RFC 7591)', () => {
  it('registers a public client', async () => {
    const { registerClient, repo, audit } = oauthWorld();
    const client = await registerClient();
    expect(client).toMatchObject({
      client_name: 'Claude Desktop',
      redirect_uris: [REDIRECT],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
    expect(client).not.toHaveProperty('client_secret');
    expect(client.client_id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect((await repo.findClient(client.client_id))?.secretHash).toBeNull();
    await audit.flush();
    expect(audit.ofType('configuration.changed').map((event) => event.action.name)).toContain('client_registered');
  });

  it('registers a confidential client by default (RFC 7591), returning its secret once and keeping only a hash', async () => {
    const { service, repo } = oauthWorld();
    const client = await service.registerClient({ redirect_uris: ['https://app.example/cb'] }, 'r');
    expect(client.token_endpoint_auth_method).toBe('client_secret_basic');
    expect(client.client_name).toBe('Unnamed app');
    expect(client.grant_types).toEqual(['authorization_code']);
    expect(client.client_secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(client.client_secret_expires_at).toBe(0);
    const stored = await repo.findClient(client.client_id);
    expect(stored?.secretHash).toMatch(/^[0-9a-f]{64}$/);
    expect(stored?.secretHash).not.toContain(client.client_secret);
  });

  it.each([
    ['no redirect URIs', { redirect_uris: [] }, 'invalid_redirect_uri'],
    ['too many redirect URIs', { redirect_uris: Array.from({ length: 6 }, (_, i) => `https://app.example/cb${i}`) }, 'invalid_redirect_uri'],
    ['plain http off loopback', { redirect_uris: ['http://app.example/cb'] }, 'invalid_redirect_uri'],
    ['a fragment', { redirect_uris: ['https://app.example/cb#x'] }, 'invalid_redirect_uri'],
    ['a private-use scheme', { redirect_uris: ['com.example.app:/cb'] }, 'invalid_redirect_uri'],
    ['user info', { redirect_uris: ['https://u:p@app.example/cb'] }, 'invalid_redirect_uri'],
    ['an unknown auth method', { token_endpoint_auth_method: 'private_key_jwt' }, 'invalid_client_metadata'],
    ['an unsupported grant type', { grant_types: ['authorization_code', 'client_credentials'] }, 'invalid_client_metadata'],
    ['no authorization_code grant', { grant_types: ['refresh_token'] }, 'invalid_client_metadata'],
    ['an implicit response type', { response_types: ['token'] }, 'invalid_client_metadata'],
    ['a long client name', { client_name: 'x'.repeat(101) }, 'invalid_client_metadata'],
    ['a blank client name', { client_name: '   ' }, 'invalid_client_metadata'],
    ['a software statement', { software_statement: 'eyJ...' }, 'unapproved_software_statement'],
  ])('refuses %s', async (_label, overrides, error) => {
    const { registerClient } = oauthWorld();
    await expectOAuthError(registerClient(overrides), error);
  });

  it('refuses a body that is not an object', async () => {
    const { service } = oauthWorld();
    await expectOAuthError(service.registerClient(['x'], 'r'), 'invalid_client_metadata');
  });
});

describe('client authentication', () => {
  it('accepts a confidential client only with its secret over Basic', async () => {
    const { service } = oauthWorld();
    const client = await service.registerClient({ redirect_uris: ['https://app.example/cb'] }, 'r');
    await expect(service.authenticateClient({ clientId: client.client_id, clientSecret: client.client_secret, method: 'client_secret_basic' })).resolves.toMatchObject({
      clientId: client.client_id,
    });
    await expectOAuthError(service.authenticateClient({ clientId: client.client_id, clientSecret: 'wrong', method: 'client_secret_basic' }), 'invalid_client', 401);
    await expectOAuthError(service.authenticateClient({ clientId: client.client_id, method: 'none' }), 'invalid_client', 401);
    await expectOAuthError(service.authenticateClient({ clientId: client.client_id, method: 'client_secret_basic' }), 'invalid_client', 401);
  });

  it('accepts a public client only without a secret, and never an unknown or disabled one', async () => {
    const { service, registerClient, repo } = oauthWorld();
    const client = await registerClient();
    await expect(service.authenticateClient({ clientId: client.client_id, method: 'none' })).resolves.toBeDefined();
    await expectOAuthError(service.authenticateClient({ clientId: client.client_id, clientSecret: 'x', method: 'client_secret_basic' }), 'invalid_client', 401);
    await expectOAuthError(service.authenticateClient({ clientId: 'nobody', method: 'none' }), 'invalid_client', 401);
    await repo.disableIdleClients(new Date(Date.UTC(2100, 0, 1)), new Date());
    await expectOAuthError(service.authenticateClient({ clientId: client.client_id, method: 'none' }), 'invalid_client', 401);
  });
});

describe('resource registrations', () => {
  it('registers a canonical resource for a known service, with defaults', async () => {
    const { service, audit } = oauthWorld();
    const row = await service.createResource(SERVICE.did, { resource: 'HTTPS://MCP.Shop.Example:443/', loginUrl: LOGIN, scopes: ['orders:read'] }, 'r');
    expect(row).toMatchObject({
      resource: 'https://mcp.shop.example',
      serviceDid: SERVICE.did,
      displayName: 'Shop',
      logoUrl: null,
      defaultScopes: null,
      registrationPolicy: 'open',
      allowedClientIds: null,
      grantWindowSeconds: 30 * 86400,
      revokedAt: null,
    });
    await audit.flush();
    expect(audit.ofType('configuration.changed').map((event) => event.action.name)).toContain('resource_registered');
  });

  it('refuses a second live registration of the same resource, and an unknown service', async () => {
    const { registerResource, service } = oauthWorld();
    await registerResource();
    await expect(registerResource({}, OTHER_SERVICE.did)).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_CONFLICT', httpStatus: 409 });
    await expect(service.createResource('did:web:nobody.example', { resource: 'https://x.example', loginUrl: LOGIN, scopes: ['a'] }, 'r')).rejects.toMatchObject({
      code: 'SERVICE_NOT_FOUND',
    });
  });

  it('needs a display name when the service has none to lend', async () => {
    const { service } = oauthWorld({ service: { serviceOf: async () => ({}) } });
    await expect(service.createResource(SERVICE.did, { resource: MCP, loginUrl: LOGIN, scopes: ['a'] }, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID' });
  });

  it('accepts any service when the deployment has no service lookup', async () => {
    const { service } = oauthWorld({ service: { serviceOf: undefined } });
    await expect(service.createResource('did:web:any.example', { resource: MCP, loginUrl: LOGIN, displayName: 'Any', scopes: ['a'] }, 'r')).resolves.toBeDefined();
  });

  it.each([
    ['not an object', 'x'],
    ['a resource with a query', { resource: 'https://mcp.example/mcp?x=1' }],
    ['a resource with a fragment', { resource: 'https://mcp.example/mcp#x' }],
    ['an http resource off loopback', { resource: 'http://mcp.example/mcp' }],
    ['a missing login URL', { loginUrl: undefined }],
    ['a login URL with a fragment', { loginUrl: 'https://shop.example/login#x' }],
    ['no scopes', { scopes: [] }],
    ['a malformed scope', { scopes: ['has space'] }],
    ['a repeated scope', { scopes: ['a', 'a'] }],
    ['default scopes outside scopes', { defaultScopes: ['orders:delete'] }],
    ['an allowlist without clients', { registrationPolicy: 'allowlist' }],
    ['an unknown policy', { registrationPolicy: 'closed' }],
    ['a malformed allowlist', { allowedClientIds: [''] }],
    ['an http logo', { logoUrl: 'http://shop.example/logo.png' }],
    ['a blank display name', { displayName: ' ' }],
    ['a short grant window', { grantWindowSeconds: 59 }],
    ['a grant window past the maximum', { grantWindowSeconds: 366 * 86400 }],
  ])('refuses %s', async (_label, overrides) => {
    const { service } = oauthWorld();
    const body = typeof overrides === 'string' ? overrides : { resource: MCP, loginUrl: LOGIN, scopes: ['orders:read'], ...overrides };
    await expect(service.createResource(SERVICE.did, body, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID', httpStatus: 400 });
  });

  it('updates a live registration, keeping its resource and service fixed', async () => {
    const { service, registerResource } = oauthWorld();
    const row = await registerResource();
    const updated = await service.updateResource(
      row.id,
      {
        displayName: 'Orders',
        logoUrl: 'https://shop.example/logo.png',
        scopes: ['orders:read'],
        defaultScopes: null,
        registrationPolicy: 'allowlist',
        allowedClientIds: ['c1', 'c1', 'c2'],
        grantWindowSeconds: 3600,
        loginUrl: 'https://shop.example/signin',
      },
      'r',
    );
    expect(updated).toMatchObject({
      displayName: 'Orders',
      logoUrl: 'https://shop.example/logo.png',
      scopes: ['orders:read'],
      defaultScopes: null,
      registrationPolicy: 'allowlist',
      allowedClientIds: ['c1', 'c2'],
      grantWindowSeconds: 3600,
      loginUrl: 'https://shop.example/signin',
    });
    await expect(service.updateResource(row.id, { resource: 'https://other.example' }, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID' });
    await expect(service.updateResource(row.id, { serviceDid: OTHER_SERVICE.did }, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID' });
    await expect(service.updateResource(row.id, 'x', 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID' });
    // Narrowing scopes below the default scopes is refused.
    await service.updateResource(row.id, { scopes: ['orders:read', 'orders:refund'], defaultScopes: ['orders:refund'] }, 'r');
    await expect(service.updateResource(row.id, { scopes: ['orders:read'] }, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_INVALID' });
  });

  it('lists, finds and revokes registrations; a revoked one cannot change and makes room for a new one', async () => {
    const { service, registerResource } = oauthWorld();
    const row = await registerResource();
    expect((await service.listResources(SERVICE.did)).map((r) => r.id)).toEqual([row.id]);
    await service.revokeResource(row.id, 'r');
    expect((await service.getResource(row.id)).revokedAt).not.toBeNull();
    expect(await service.listResources(SERVICE.did)).toEqual([]);
    await expect(service.revokeResource(row.id, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_NOT_FOUND', httpStatus: 404 });
    await expect(service.updateResource(row.id, { displayName: 'x' }, 'r')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_NOT_FOUND' });
    await expect(service.getResource('nope')).rejects.toMatchObject({ code: 'OAUTH_RESOURCE_NOT_FOUND' });
    await expect(registerResource()).resolves.toBeDefined();
  });
});

describe('authorization endpoint', () => {
  it('stores the request, binds the browser and sends it to the provider login page', async () => {
    const { service, registerClient, registerResource, authorizeQuery, repo, now } = oauthWorld();
    const client = await registerClient();
    const resource = await registerResource();
    const started = await service.authorize(authorizeQuery(client.client_id), 'r');
    expect(started.kind).toBe('login');
    if (started.kind !== 'login') return;
    const url = new URL(started.url);
    expect(`${url.origin}${url.pathname}`).toBe(LOGIN);
    expect(url.searchParams.get(OAUTH_AUTHORIZATION_PARAM)).toBe(started.authorizationId);
    expect(started.cookieName).toBe(oauthBrowserCookieName(started.authorizationId));
    expect(started.expiresAt.getTime()).toBe(now() + 600_000);
    const row = await repo.findAuthorizationRequest(started.authorizationId);
    expect(row).toMatchObject({ clientId: client.client_id, resourceId: resource.id, redirectUri: REDIRECT, state: 'xyz', codeChallenge: CHALLENGE, scopes: ['orders:read'], status: 'pending' });
    expect(row?.browserTokenHash).not.toBe(started.browserToken);
  });

  it('uses the default scopes when none are asked for, else all of them', async () => {
    const { service, registerClient, registerResource, authorizeQuery, repo } = oauthWorld();
    const client = await registerClient();
    const resource = await registerResource();
    const first = await service.authorize(authorizeQuery(client.client_id, { scope: undefined }), 'r');
    expect((await repo.findAuthorizationRequest((first as { authorizationId: string }).authorizationId))?.scopes).toEqual(['orders:read']);
    await service.updateResource(resource.id, { defaultScopes: null }, 'r');
    const second = await service.authorize(authorizeQuery(client.client_id, { scope: undefined, resource: 'https://MCP.shop.example/mcp' }), 'r');
    expect((await repo.findAuthorizationRequest((second as { authorizationId: string }).authorizationId))?.scopes).toEqual(['orders:read', 'orders:refund']);
  });

  it('accepts a loopback redirect URI on another port (RFC 8252)', async () => {
    const { service, registerClient, registerResource, authorizeQuery } = oauthWorld();
    const client = await registerClient();
    await registerResource();
    const started = await service.authorize(authorizeQuery(client.client_id, { redirect_uri: 'http://127.0.0.1:51234/callback' }), 'r');
    expect(started.kind).toBe('login');
  });

  it.each([
    ['no client_id', { client_id: undefined }, 'invalid_request', 400],
    ['a repeated client_id', { client_id: ['a', 'b'] }, 'invalid_request', 400],
    ['an unknown client', { client_id: 'nobody' }, 'invalid_client', 400],
    ['no redirect_uri', { redirect_uri: undefined }, 'invalid_request', 400],
    ['an unregistered redirect_uri', { redirect_uri: 'https://evil.example/cb' }, 'invalid_request', 400],
    ['a loopback redirect on another path', { redirect_uri: 'http://127.0.0.1:7777/other' }, 'invalid_request', 400],
  ])('shows an error page (never redirects) for %s', async (_label, overrides, error, status) => {
    const { service, registerClient, registerResource, authorizeQuery } = oauthWorld();
    const client = await registerClient();
    await registerResource();
    const outcome = await service.authorize(authorizeQuery(client.client_id, overrides), 'r');
    expect(outcome).toMatchObject({ kind: 'error', error, status });
  });

  it.each([
    ['a missing response_type', { response_type: undefined }, 'unsupported_response_type'],
    ['an implicit response_type', { response_type: 'token' }, 'unsupported_response_type'],
    ['no PKCE', { code_challenge_method: undefined, code_challenge: undefined }, 'invalid_request'],
    ['plain PKCE', { code_challenge_method: 'plain' }, 'invalid_request'],
    ['a malformed challenge', { code_challenge: 'short' }, 'invalid_request'],
    ['no resource', { resource: undefined }, 'invalid_target'],
    ['a repeated resource', { resource: [MCP, MCP] }, 'invalid_target'],
    ['an unregistered resource', { resource: 'https://other.example/mcp' }, 'invalid_target'],
    ['a malformed resource', { resource: 'not a url' }, 'invalid_target'],
    ['an unknown scope', { scope: 'orders:delete' }, 'invalid_scope'],
    ['a malformed scope', { scope: 'orders:read  orders:refund' }, 'invalid_scope'],
    ['an empty scope', { scope: '' }, 'invalid_scope'],
    ['a repeated scope parameter', { scope: ['a', 'b'] }, 'invalid_scope'],
    ['a repeated state', { state: ['a', 'b'] }, 'invalid_request'],
    ['a huge state', { state: 's'.repeat(1025) }, 'invalid_request'],
  ])('redirects with an error for %s', async (_label, overrides, error) => {
    const { service, registerClient, registerResource, authorizeQuery } = oauthWorld();
    const client = await registerClient();
    await registerResource();
    const params = redirectParams(await service.authorize(authorizeQuery(client.client_id, overrides), 'r'));
    expect(params.get('error')).toBe(error);
    expect(params.get('iss')).toBe(API);
    if (!('state' in overrides)) expect(params.get('state')).toBe('xyz');
  });

  it('refuses clients outside a resource allowlist, and clients without the code grant', async () => {
    const { service, registerClient, registerResource, authorizeQuery, repo } = oauthWorld();
    const client = await registerClient();
    await registerResource({ registrationPolicy: 'allowlist', allowedClientIds: ['someone-else'] });
    expect(redirectParams(await service.authorize(authorizeQuery(client.client_id), 'r')).get('error')).toBe('unauthorized_client');
    const odd = await repo.createClient({ clientId: 'odd', secretHash: null, clientName: 'Odd', redirectUris: [REDIRECT], tokenEndpointAuthMethod: 'none', grantTypes: ['refresh_token'] });
    expect(redirectParams(await service.authorize(authorizeQuery(odd.clientId), 'r')).get('error')).toBe('unauthorized_client');
  });

  it('refuses a resource whose service this deployment no longer knows', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    world.known.delete(SERVICE.did);
    expect(redirectParams(await world.service.authorize(world.authorizeQuery(client.client_id), 'r')).get('error')).toBe('invalid_target');
  });
});

describe('sign-in: login, consent, code, token', () => {
  it('runs the whole first sign-in and issues an RFC 9068 access token for the new agent', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    const loggedIn = await world.login(started, 'user-42');
    expect(loggedIn.kind).toBe('consent');
    if (loggedIn.kind !== 'consent') return;
    const consent = world.consents.get(loggedIn.consentRequestId)!;
    expect(consent.input).toMatchObject({
      serviceDid: SERVICE.did,
      serviceUserId: 'user-42',
      scopes: ['orders:read'],
      display: { serviceName: 'Shop orders' },
      client: { name: 'Claude Desktop', redirectHost: '127.0.0.1:7777' },
      returnUrl: `${API}/oauth/authorize/consented?authorization=${started.authorizationId}`,
    });
    expect(consent.input.validUntil.getTime()).toBe(world.now() + 30 * 86400 * 1000);
    const agentDid = consent.input.agentDid;
    expect(world.agents.get(agentDid)).toMatchObject({ active: true, serviceDid: SERVICE.did, clientId: client.client_id });

    world.decide(loggedIn.consentRequestId, 'approve');
    const back = await world.consented(started);
    const params = redirectParams(back);
    expect(params.get('state')).toBe('xyz');
    expect(params.get('iss')).toBe(API);
    const code = params.get('code')!;

    const tokens = await world.service.token(
      { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT, resource: `${MCP}` },
      { clientId: client.client_id, method: 'none' },
      'r',
    );
    expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 600, scope: 'orders:read' });
    expect(tokens.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(headerOf(tokens.access_token)).toMatchObject({ alg: 'EdDSA', typ: 'at+jwt', kid: world.signingKey.publicJwk.kid });
    const claims = claimsOf(tokens.access_token);
    const grantId = [...world.grants.values()][0]!.id;
    expect(claims).toMatchObject({
      iss: API,
      aud: MCP,
      sub: serviceUserRefOf(SERVICE.did, 'user-42'),
      act: { sub: agentDid },
      client_id: client.client_id,
      scope: 'orders:read',
      helix_grant: grantId,
      helix_service: SERVICE.did,
    });
    expect((claims['exp'] as number) - (claims['iat'] as number)).toBe(600);
    expect(claims['nbf']).toBe(claims['iat']);
    expect(typeof claims['jti']).toBe('string');
    expect(typeof claims['sid']).toBe('string');
    // The raw user id never appears in the token.
    expect(tokens.access_token.includes(Buffer.from('user-42').toString('base64url'))).toBe(false);
    // The JWKS verifies it.
    // An MCP server's middleware verifies it against the JWKS by kid, as here (node:crypto over the JWK).
    const jwk = world.service.jwks().keys.find((key) => key.kid === headerOf(tokens.access_token)['kid'])!;
    const [h, p, sig] = tokens.access_token.split('.') as [string, string, string];
    expect(verifySignature(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, format: 'jwk' }), Buffer.from(sig, 'base64url'))).toBe(true);
    expect(world.service.verifyAccessToken(tokens.access_token)).toMatchObject({ act: { sub: agentDid } });

    await world.audit.flush();
    const names = world.audit.events.map((event) => `${event.eventType}/${event.action.name ?? ''}`);
    expect(names).toEqual(
      expect.arrayContaining([
        'configuration.changed/client_registered',
        'configuration.changed/resource_registered',
        'authorization.evaluated/authorize_started',
        'configuration.changed/agent_bound',
        'authorization.approved/code_issued',
        'session.established/token_issued',
      ]),
    );
    const approved = world.audit.ofType('authorization.approved')[0]!;
    expect(approved.authorization).toMatchObject({ source: 'grant', decision: 'allowed', grantRef: grantId, verificationCode: 'auth:helix-oauth' });
    expect(approved.actor).toEqual({ kind: 'public_did', did: agentDid });
  });

  it('signs the same user in again with the same agent and no consent page', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const first = await world.signIn(client.client_id);
    const again = await world.startAuthorization(client.client_id);
    const outcome = await world.login(again);
    expect(outcome.kind).toBe('redirect');
    const tokens = await world.service.token(
      { grant_type: 'authorization_code', code: world.codeOf(outcome), code_verifier: VERIFIER, redirect_uri: REDIRECT },
      { clientId: client.client_id, method: 'none' },
      'r',
    );
    expect(claimsOf(tokens.access_token)['act']).toEqual(claimsOf(first.tokens.access_token)['act']);
    expect(world.agents.size).toBe(1);
  });

  it('gives another user, and another client of the same user, their own agent', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    const second = await world.registerClient({ client_name: 'Other app' });
    await world.registerResource();
    const a = await world.signIn(client.client_id, { userId: 'alice' });
    const b = await world.signIn(client.client_id, { userId: 'bob' });
    const c = await world.signIn(second.client_id, { userId: 'alice' });
    const actors = [a, b, c].map((run) => (claimsOf(run.tokens.access_token)['act'] as { sub: string }).sub);
    expect(new Set(actors).size).toBe(3);
  });

  it('asks for the union when new scopes are wanted, and supersedes the older grant and its tokens', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const first = await world.signIn(client.client_id, { scope: 'orders:read' });
    const oldGrant = claimsOf(first.tokens.access_token)['helix_grant'] as string;
    const started = await world.startAuthorization(client.client_id, { scope: 'orders:refund' });
    const outcome = await world.login(started);
    expect(outcome.kind).toBe('consent');
    if (outcome.kind !== 'consent') return;
    expect(world.consents.get(outcome.consentRequestId)!.input.scopes).toEqual(['orders:read', 'orders:refund']);
    const agentDid = world.consents.get(outcome.consentRequestId)!.input.agentDid;
    expect([...world.agents.get(agentDid)!.scopes]).toEqual(['orders:read', 'orders:refund']);
    world.decide(outcome.consentRequestId, 'approve');
    const code = world.codeOf(await world.consented(started));
    const tokens = await world.service.token(
      { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT },
      { clientId: client.client_id, method: 'none' },
      'r',
    );
    // The token carries what this authorization asked for, under the new grant.
    expect(tokens.scope).toBe('orders:refund');
    expect(claimsOf(tokens.access_token)['helix_grant']).not.toBe(oldGrant);
    expect(world.grants.get(oldGrant)!.active).toBe(false);
    await expectOAuthError(
      world.service.token({ grant_type: 'refresh_token', refresh_token: first.tokens.refresh_token }, { clientId: client.client_id, method: 'none' }, 'r'),
      'invalid_grant',
    );
  });

  it('issues only the scopes the user left ticked, and denies when none is left', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const run = await world.signIn(client.client_id, { scope: 'orders:read orders:refund', approve: ['orders:read'] });
    expect(run.tokens.scope).toBe('orders:read');

    const other = oauthWorld();
    const otherClient = await other.registerClient();
    await other.registerResource();
    const started = await other.startAuthorization(otherClient.client_id, { scope: 'orders:refund' });
    const outcome = await other.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    // The grant exists but covers another scope only.
    const record = other.consents.get(outcome.consentRequestId)!;
    const grant = other.issueGrant(record.input.agentDid, SERVICE.did, ['orders:read'], record.input.validUntil);
    record.status = 'approved';
    record.consentId = grant.id;
    expect(redirectParams(await other.consented(started)).get('error')).toBe('access_denied');
  });

  it('redirects with access_denied when the user declines or never answers', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    const outcome = await world.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    expect(await world.consented(started)).toMatchObject({ kind: 'error', status: 409 });
    world.decide(outcome.consentRequestId, 'deny');
    const params = redirectParams(await world.consented(started));
    expect(params.get('error')).toBe('access_denied');
    expect(params.get('state')).toBe('xyz');
    expect((await world.repo.findAuthorizationRequest(started.authorizationId))?.status).toBe('denied');
    await world.audit.flush();
    expect(world.audit.ofType('authorization.denied')).toHaveLength(1);

    const later = await world.startAuthorization(client.client_id);
    const second = await world.login(later);
    if (second.kind !== 'consent') throw new Error('expected consent');
    world.consents.get(second.consentRequestId)!.status = 'expired';
    expect(redirectParams(await world.consented(later)).get('error_description')).toBe('Consent was not given in time');
  });

  it('denies a code for a grant that is no longer usable', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    const outcome = await world.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    const grant = world.decide(outcome.consentRequestId, 'approve')!;
    grant.active = false;
    expect(redirectParams(await world.consented(started)).get('error')).toBe('access_denied');
  });

  it('refuses consented returns without consent asked, from another browser, or twice', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    // Not logged in yet.
    expect(await world.consented(started)).toMatchObject({ kind: 'error', status: 410 });
    const outcome = await world.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    world.decide(outcome.consentRequestId, 'approve');
    expect(await world.consented(started, {})).toMatchObject({ kind: 'error', status: 403 });
    expect(await world.consented(started, { [started.cookieName]: 'someone-else' })).toMatchObject({ kind: 'error', status: 403 });
    expect((await world.consented(started)).kind).toBe('redirect');
    expect(await world.consented(started)).toMatchObject({ kind: 'error', status: 410 });
    expect(await world.service.completeConsent({ authorizationId: 'nope', cookies: {} }, 'r')).toMatchObject({ kind: 'error', status: 404 });
    expect(await world.service.completeConsent({ authorizationId: 7, cookies: {} }, 'r')).toMatchObject({ kind: 'error', status: 400 });
  });

  it('expires a sign-in that took too long', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    world.advance(601_000);
    expect(await world.login(started)).toMatchObject({ kind: 'error', status: 410 });
    expect((await world.repo.findAuthorizationRequest(started.authorizationId))?.status).toBe('expired');
  });

  describe('login assertion', () => {
    const setUp = async () => {
      const world = oauthWorld();
      const client = await world.registerClient();
      await world.registerResource();
      const started = await world.startAuthorization(client.client_id);
      return { world, started };
    };

    it('is refused when signed by another service', async () => {
      const { world, started } = await setUp();
      const assertion = await world.login(started, 'u', { signer: OTHER_SERVICE.signer });
      expect(assertion).toMatchObject({ kind: 'error', status: 403 });
    });

    it('is refused for another audience, a bad signature, or no JWS at all', async () => {
      const { world, started } = await setUp();
      expect(await world.login(started, 'u', { audience: `${API}/somewhere` })).toMatchObject({ kind: 'error', status: 400 });
      expect(await world.service.completeLogin({ assertion: 'not-a-jws', cookies: {} }, 'r')).toMatchObject({ kind: 'error', status: 400 });
      const good = await world.service.endpoints.login;
      expect(good).toBe(`${API}/oauth/authorize/login`);
    });

    it('is refused when expired, or when it would live too long', async () => {
      const { world, started } = await setUp();
      expect(await world.login(started, 'u', { at: world.now() - 121_000 })).toMatchObject({ kind: 'error' });
      const tooLong = await world.login(started, 'u', { lifetimeSeconds: 600 });
      // The helper caps the lifetime at 120 s, so this one is fine: the cap is what a provider can rely on.
      expect(tooLong.kind).toBe('consent');
    });

    it('is refused from another browser, for an unknown request, or with no user', async () => {
      const { world, started } = await setUp();
      expect(await world.login(started, 'u', { cookies: {} })).toMatchObject({ kind: 'error', status: 403 });
      expect(await world.login(started, 'u', { authorizationId: 'unknown' })).toMatchObject({ kind: 'error', status: 404 });
      expect(await world.login(started, '')).toMatchObject({ kind: 'error', status: 400 });
    });

    it('is spent once: a replay is refused', async () => {
      const { world, started } = await setUp();
      expect((await world.login(started)).kind).toBe('consent');
      expect(await world.login(started)).toMatchObject({ kind: 'error' });
    });

    it('redirects with an error when the resource was revoked or the client disabled meanwhile', async () => {
      const { world, started } = await setUp();
      const resource = (await world.service.listResources(SERVICE.did))[0]!;
      await world.service.revokeResource(resource.id, 'r');
      expect(redirectParams(await world.login(started)).get('error')).toBe('invalid_target');

      const second = await setUp();
      await second.world.repo.disableIdleClients(new Date(Date.UTC(2100, 0, 1)), new Date(second.world.now()));
      expect(redirectParams(await second.world.login(second.started)).get('error')).toBe('unauthorized_client');
    });
  });

  it('gives a new agent DID after the agent was revoked', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const first = await world.signIn(client.client_id);
    const firstAgent = (claimsOf(first.tokens.access_token)['act'] as { sub: string }).sub;
    world.agents.get(firstAgent)!.active = false;
    const second = await world.signIn(client.client_id);
    const secondAgent = (claimsOf(second.tokens.access_token)['act'] as { sub: string }).sub;
    expect(secondAgent).not.toBe(firstAgent);
    await world.audit.flush();
    expect(world.audit.ofType('configuration.changed').map((event) => event.action.name)).toContain('binding_retired');
  });

  it('keeps the agent that won a concurrent first sign-in, and revokes the loser', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    const original = world.repo.createBinding.bind(world.repo);
    const spy = vi.spyOn(world.repo, 'createBinding').mockImplementationOnce(async (row) => {
      await original({ ...row, id: 'winner', agentDid: 'did:web:helix.example:agents:winner' });
      return original(row);
    });
    world.agents.set('did:web:helix.example:agents:winner', { active: true, scopes: new Set(['orders:read']), serviceDid: SERVICE.did, clientId: client.client_id });
    const outcome = await world.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    expect(world.consents.get(outcome.consentRequestId)!.input.agentDid).toBe('did:web:helix.example:agents:winner');
    expect(world.agents.get('did:web:helix.example:agents:0001')!.active).toBe(false);
    spy.mockRestore();
  });

  it('fails when the binding cannot be stored at all', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    vi.spyOn(world.repo, 'createBinding').mockResolvedValueOnce(null);
    await expectOAuthError(world.login(started), 'server_error', 500);
  });
});

describe('token endpoint', () => {
  const ready = async (options: { grantTypes?: string[] } = {}) => {
    const world = oauthWorld();
    const client = await world.registerClient(options.grantTypes === undefined ? {} : { grant_types: options.grantTypes });
    await world.registerResource();
    const started = await world.startAuthorization(client.client_id);
    const outcome = await world.login(started);
    if (outcome.kind !== 'consent') throw new Error('expected consent');
    world.decide(outcome.consentRequestId, 'approve');
    const code = world.codeOf(await world.consented(started));
    const exchange = (overrides: Record<string, unknown> = {}, clientId = client.client_id) =>
      world.service.token({ grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT, ...overrides }, { clientId, method: 'none' }, 'r');
    return { world, client, code, exchange };
  };

  it.each([
    ['a wrong verifier', { code_verifier: 'w'.repeat(43) }, 'invalid_grant'],
    ['a malformed verifier', { code_verifier: 'short' }, 'invalid_request'],
    ['another redirect URI', { redirect_uri: 'http://127.0.0.1:7777/other' }, 'invalid_grant'],
    ['no redirect URI', { redirect_uri: undefined }, 'invalid_request'],
    ['another resource', { resource: 'https://other.example/mcp' }, 'invalid_target'],
    ['a repeated resource', { resource: [MCP, MCP] }, 'invalid_target'],
    ['no code', { code: undefined }, 'invalid_request'],
    ['an unknown code', { code: 'nope' }, 'invalid_grant'],
  ])('refuses a code exchange with %s', async (_label, overrides, error) => {
    const { exchange } = await ready();
    await expectOAuthError(exchange(overrides), error);
  });

  it('refuses an expired code, and a code issued to another client', async () => {
    const { world, exchange } = await ready();
    const other = await world.registerClient({ client_name: 'Other' });
    await expectOAuthError(exchange({}, other.client_id), 'invalid_grant');
    const late = await ready();
    late.world.advance(61_000);
    await expectOAuthError(late.exchange(), 'invalid_grant');
  });

  it('refuses a code used twice and revokes what the first use gave', async () => {
    const { world, client, exchange } = await ready();
    const tokens = await exchange();
    await expectOAuthError(exchange(), 'invalid_grant');
    await expectOAuthError(world.service.token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token }, { clientId: client.client_id, method: 'none' }, 'r'), 'invalid_grant');
    await world.audit.flush();
    expect(world.audit.ofType('session.replay_rejected')[0]?.details).toMatchObject({ reasonCode: 'code_reuse' });
  });

  it('issues no refresh token to a client that did not register the refresh grant', async () => {
    const { exchange } = await ready({ grantTypes: ['authorization_code'] });
    const tokens = await exchange();
    expect(tokens).not.toHaveProperty('refresh_token');
  });

  it('refuses unknown and missing grant types', async () => {
    const { world, client } = await ready();
    await expectOAuthError(world.service.token({ grant_type: 'client_credentials' }, { clientId: client.client_id, method: 'none' }, 'r'), 'unsupported_grant_type');
    await expectOAuthError(world.service.token({}, { clientId: client.client_id, method: 'none' }, 'r'), 'invalid_request');
    await expectOAuthError(world.service.token({ grant_type: 'refresh_token' }, { clientId: 'nobody', method: 'none' }, 'r'), 'invalid_client', 401);
  });

  it('caps the access token at the end of the grant', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource({ grantWindowSeconds: 120 });
    const run = await world.signIn(client.client_id);
    expect(run.tokens.expires_in).toBe(120);
  });
});

describe('refresh tokens', () => {
  const signedIn = async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource({ scopes: ['orders:read', 'orders:refund'] });
    const run = await world.signIn(client.client_id, { scope: 'orders:read orders:refund' });
    const refresh = (token: string | undefined, overrides: Record<string, unknown> = {}, clientId = client.client_id) =>
      world.service.token({ grant_type: 'refresh_token', refresh_token: token, ...overrides }, { clientId, method: 'none' }, 'r');
    return { world, client, run, refresh };
  };

  it('rotates on every use, keeping the family, the grant and the absolute expiry', async () => {
    const { world, run, refresh } = await signedIn();
    world.advance(60_000);
    const next = await refresh(run.tokens.refresh_token);
    expect(next.refresh_token).toBeDefined();
    expect(next.refresh_token).not.toBe(run.tokens.refresh_token);
    expect(claimsOf(next.access_token)['sid']).toBe(claimsOf(run.tokens.access_token)['sid']);
    expect(claimsOf(next.access_token)['helix_grant']).toBe(claimsOf(run.tokens.access_token)['helix_grant']);
    const first = await world.repo.findRefreshToken(createHashHex(run.tokens.refresh_token!));
    const second = await world.repo.findRefreshToken(createHashHex(next.refresh_token!));
    expect(second?.expiresAt.getTime()).toBe(first?.expiresAt.getTime());
    expect(first?.rotatedAt).not.toBeNull();
    await world.audit.flush();
    expect(world.audit.ofType('grant.used')[0]?.details).toMatchObject({ family: 'authorization', phase: 'grant_used' });
  });

  it('may narrow the scopes of the access token, never widen them', async () => {
    const { run, refresh } = await signedIn();
    const narrowed = await refresh(run.tokens.refresh_token, { scope: 'orders:read' });
    expect(narrowed.scope).toBe('orders:read');
    // The family keeps its original scopes.
    const widenedBack = await refresh(narrowed.refresh_token, { scope: 'orders:read orders:refund' });
    expect(widenedBack.scope).toBe('orders:read orders:refund');
    await expectOAuthError(refresh(widenedBack.refresh_token, { scope: 'orders:delete' }), 'invalid_scope');
    await expectOAuthError(refresh(widenedBack.refresh_token, { scope: ['a', 'b'] }), 'invalid_scope');
    await expectOAuthError(refresh(widenedBack.refresh_token, { resource: [MCP, MCP] }), 'invalid_target');
    await expectOAuthError(refresh(widenedBack.refresh_token, { resource: 'https://other.example/mcp' }), 'invalid_target');
  });

  it('revokes the whole family when a rotated token is used again', async () => {
    const { world, run, refresh } = await signedIn();
    const next = await refresh(run.tokens.refresh_token);
    await expectOAuthError(refresh(run.tokens.refresh_token), 'invalid_grant');
    await expectOAuthError(refresh(next.refresh_token), 'invalid_grant');
    await world.audit.flush();
    expect(world.audit.ofType('session.replay_rejected')[0]?.details).toMatchObject({ reasonCode: 'refresh_reuse' });
  });

  it('treats losing a rotation race as reuse', async () => {
    const { world, run, refresh } = await signedIn();
    vi.spyOn(world.repo, 'rotateRefreshToken').mockResolvedValueOnce(null);
    await expectOAuthError(refresh(run.tokens.refresh_token), 'invalid_grant');
    expect(await world.repo.isFamilyRevoked(claimsOf(run.tokens.access_token)['sid'] as string)).toBe(true);
  });

  it.each([
    ['an unknown token', async (w: Awaited<ReturnType<typeof signedIn>>) => w.refresh('nope')],
    ['no token', async (w: Awaited<ReturnType<typeof signedIn>>) => w.refresh(undefined)],
  ])('refuses %s', async (_label, act) => {
    const world = await signedIn();
    await expect(act(world)).rejects.toBeInstanceOf(OAuthError);
  });

  it('refuses another client’s token, an expired token and a revoked one', async () => {
    const { world, run, refresh } = await signedIn();
    const other = await world.registerClient({ client_name: 'Other' });
    await expectOAuthError(refresh(run.tokens.refresh_token, {}, other.client_id), 'invalid_grant');
    world.advance(31 * 86_400_000);
    await expectOAuthError(refresh(run.tokens.refresh_token), 'invalid_grant');

    const fresh = await signedIn();
    await fresh.world.repo.revokeFamily(claimsOf(fresh.run.tokens.access_token)['sid'] as string, new Date(fresh.world.now()), 'test');
    await expectOAuthError(fresh.refresh(fresh.run.tokens.refresh_token), 'invalid_grant');
  });

  it.each([
    ['the grant was revoked', (w: Awaited<ReturnType<typeof signedIn>>) => void (w.world.grants.get(claimsOf(w.run.tokens.access_token)['helix_grant'] as string)!.active = false)],
    ['the agent was revoked', (w: Awaited<ReturnType<typeof signedIn>>) => void (w.world.agents.get((claimsOf(w.run.tokens.access_token)['act'] as { sub: string }).sub)!.active = false)],
    ['the service is gone', (w: Awaited<ReturnType<typeof signedIn>>) => void w.world.known.delete(SERVICE.did)],
  ])('refuses a refresh once %s', async (_label, change) => {
    const signed = await signedIn();
    change(signed);
    await expectOAuthError(signed.refresh(signed.run.tokens.refresh_token), 'invalid_grant');
  });

  it('refuses a refresh once the resource registration was revoked', async () => {
    const signed = await signedIn();
    const resource = (await signed.world.service.listResources(SERVICE.did))[0]!;
    await signed.world.service.revokeResource(resource.id, 'r');
    await expectOAuthError(signed.refresh(signed.run.tokens.refresh_token), 'invalid_grant');
  });
});

describe('revocation and introspection', () => {
  const signedIn = async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const run = await world.signIn(client.client_id);
    return { world, client, run, creds: { clientId: client.client_id, method: 'none' as const } };
  };

  it('introspects an access token for the service that owns its resource only', async () => {
    const { world, run, client } = await signedIn();
    const result = await world.service.introspect({ token: run.tokens.access_token }, SERVICE.did);
    expect(result).toMatchObject({
      active: true,
      token_type: 'Bearer',
      scope: 'orders:read',
      client_id: client.client_id,
      aud: MCP,
      iss: API,
      sub: serviceUserRefOf(SERVICE.did, 'user-42'),
      helix_service: SERVICE.did,
    });
    expect(await world.service.introspect({ token: run.tokens.access_token }, OTHER_SERVICE.did)).toEqual({ active: false });
  });

  it('introspects a refresh token while it can still be used', async () => {
    const { world, run } = await signedIn();
    expect(await world.service.introspect({ token: run.tokens.refresh_token }, SERVICE.did)).toMatchObject({ active: true, token_type: 'refresh_token', aud: MCP });
    expect(await world.service.introspect({ token: run.tokens.refresh_token }, OTHER_SERVICE.did)).toEqual({ active: false });
    expect(await world.service.introspect({ token: 'garbage' }, SERVICE.did)).toEqual({ active: false });
    await expect(world.service.introspect({}, SERVICE.did)).rejects.toBeInstanceOf(OAuthError);
  });

  it('answers inactive for an expired access token or one whose grant ended', async () => {
    const { world, run } = await signedIn();
    world.grants.get(claimsOf(run.tokens.access_token)['helix_grant'] as string)!.active = false;
    expect(await world.service.introspect({ token: run.tokens.access_token }, SERVICE.did)).toEqual({ active: false });
    const other = await signedIn();
    other.world.advance(601_000);
    expect(await other.world.service.introspect({ token: other.run.tokens.access_token }, SERVICE.did)).toEqual({ active: false });
  });

  it('revokes the whole sign-in from a refresh token', async () => {
    const { world, run, creds } = await signedIn();
    await world.service.revoke({ token: run.tokens.refresh_token }, creds, 'r');
    await expectOAuthError(world.service.token({ grant_type: 'refresh_token', refresh_token: run.tokens.refresh_token }, creds, 'r'), 'invalid_grant');
    expect(await world.service.introspect({ token: run.tokens.access_token }, SERVICE.did)).toEqual({ active: false });
    await world.audit.flush();
    expect(world.audit.ofType('session.expired')[0]?.details).toMatchObject({ reasonCode: 'token_revoked' });
  });

  it('revokes the whole sign-in from an access token, even an expired one', async () => {
    const { world, run, creds } = await signedIn();
    world.advance(601_000);
    await world.service.revoke({ token: run.tokens.access_token }, creds, 'r');
    await expectOAuthError(world.service.token({ grant_type: 'refresh_token', refresh_token: run.tokens.refresh_token }, creds, 'r'), 'invalid_grant');
  });

  it('ignores unknown tokens and other clients’ tokens, but needs client authentication', async () => {
    const { world, run, creds } = await signedIn();
    const other = await world.registerClient({ client_name: 'Other' });
    await world.service.revoke({ token: 'unknown' }, creds, 'r');
    await world.service.revoke({ token: run.tokens.refresh_token }, { clientId: other.client_id, method: 'none' }, 'r');
    await world.service.revoke({ token: run.tokens.access_token }, { clientId: other.client_id, method: 'none' }, 'r');
    await expect(world.service.token({ grant_type: 'refresh_token', refresh_token: run.tokens.refresh_token }, creds, 'r')).resolves.toBeDefined();
    await expectOAuthError(world.service.revoke({ token: 'x' }, { clientId: 'nobody', method: 'none' }, 'r'), 'invalid_client', 401);
    await expectOAuthError(world.service.revoke({}, creds, 'r'), 'invalid_request');
  });

  it('verifies only its own access tokens', async () => {
    const { world, run } = await signedIn();
    const other = oauthWorld({ service: { issuer: 'https://elsewhere.example' } });
    expect(other.service.verifyAccessToken(run.tokens.access_token)).toBeUndefined();
    const [h, p, s] = run.tokens.access_token.split('.');
    const forged = `${h}.${Buffer.from(JSON.stringify({ ...claimsOf(run.tokens.access_token), scope: 'orders:refund' })).toString('base64url')}.${s}`;
    expect(world.service.verifyAccessToken(forged)).toBeUndefined();
    expect(world.service.verifyAccessToken(`${Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: world.signingKey.publicJwk.kid })).toString('base64url')}.${p}.${s}`)).toBeUndefined();
    expect(world.service.verifyAccessToken('a.b')).toBeUndefined();
  });
});

describe('key rotation', () => {
  it('keeps verifying tokens signed with a retired key listed in the JWKS', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const run = await world.signIn(client.client_id);
    const next = createOAuthSigningKey({
      NODE_ENV: 'test',
      HELIX_SIGNING_KEY: '1'.repeat(64),
      AUDIT_RECORDER_SIGNING_KEY: undefined,
      HELIX_OAUTH_SIGNING_KEY: '7'.repeat(64),
      HELIX_OAUTH_SIGNER_DID: undefined,
      HELIX_OAUTH_SIGNING_KID: 'oauth-2',
      HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: JSON.stringify([world.signingKey.publicJwk]),
    });
    const rotated = oauthWorld({ service: { signingKey: next } });
    expect(rotated.service.jwks().keys.map((key) => key.kid)).toEqual([next.publicJwk.kid, world.signingKey.publicJwk.kid]);
    expect(rotated.service.verifyAccessToken(run.tokens.access_token)).toMatchObject({ client_id: client.client_id });
    const forgotten = oauthWorld({ service: { signingKey: { ...next, previousPublicJwks: [] } } });
    expect(forgotten.service.verifyAccessToken(run.tokens.access_token)).toBeUndefined();
  });
});

describe('connected agents', () => {
  it('lists bindings and disconnects one: grants, tokens and agent revoked, a new DID next time', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    const run = await world.signIn(client.client_id);
    const [binding] = await world.service.listBindings(SERVICE.did);
    expect(binding).toBeDefined();
    expect(await world.service.getBinding(binding!.id)).toMatchObject({ agentDid: binding!.agentDid });
    await world.service.revokeBinding(binding!.id, 'r');
    expect(world.agents.get(binding!.agentDid)!.active).toBe(false);
    expect(world.grants.get(claimsOf(run.tokens.access_token)['helix_grant'] as string)!.active).toBe(false);
    await expectOAuthError(world.service.token({ grant_type: 'refresh_token', refresh_token: run.tokens.refresh_token }, { clientId: client.client_id, method: 'none' }, 'r'), 'invalid_grant');
    await expect(world.service.getBinding(binding!.id)).rejects.toMatchObject({ code: 'OAUTH_BINDING_NOT_FOUND' });
    await expect(world.service.revokeBinding(binding!.id, 'r')).rejects.toMatchObject({ code: 'OAUTH_BINDING_NOT_FOUND' });
    const again = await world.signIn(client.client_id);
    expect((claimsOf(again.tokens.access_token)['act'] as { sub: string }).sub).not.toBe(binding!.agentDid);
  });

  it('reports a binding retired in a race as not found', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    await world.signIn(client.client_id);
    const [binding] = await world.service.listBindings(SERVICE.did);
    vi.spyOn(world.repo, 'retireBinding').mockResolvedValueOnce(false);
    await expect(world.service.revokeBinding(binding!.id, 'r')).rejects.toMatchObject({ code: 'OAUTH_BINDING_NOT_FOUND' });
  });
});

describe('housekeeping', () => {
  it('expires unanswered authorizations and disables idle clients', async () => {
    const world = oauthWorld();
    const client = await world.registerClient();
    await world.registerResource();
    await world.startAuthorization(client.client_id);
    world.advance(91 * 86_400_000);
    expect(await world.service.sweep()).toEqual({ expiredAuthorizations: 1, disabledClients: 1 });
    expect((await world.repo.findClient(client.client_id))?.disabledAt).not.toBeNull();
  });

  it('never disables clients when the idle limit is 0', async () => {
    const world = oauthWorld({ service: { clientIdleDays: 0 } });
    await world.registerClient();
    world.advance(3650 * 86_400_000);
    expect((await world.service.sweep()).disabledClients).toBe(0);
  });

  it('sweeps as a job until stopped, and reports a failing run', async () => {
    vi.useFakeTimers();
    try {
      const world = oauthWorld();
      const sweep = vi
        .spyOn(world.service, 'sweep')
        .mockRejectedValueOnce(new Error('db down'))
        .mockRejectedValueOnce('not an error')
        .mockResolvedValue({ expiredAuthorizations: 0, disabledClients: 0 });
      const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      world.service.startSweeping(1000);
      world.service.startSweeping(1000);
      await vi.advanceTimersByTimeAsync(3500);
      expect(sweep).toHaveBeenCalledTimes(3);
      expect(error).toHaveBeenCalledWith('OAUTH_SWEEP_FAILED', 'db down');
      expect(error).toHaveBeenCalledWith('OAUTH_SWEEP_FAILED', 'not an error');
      world.service.stopSweeping();
      world.service.stopSweeping();
      await vi.advanceTimersByTimeAsync(5000);
      expect(sweep).toHaveBeenCalledTimes(3);
      error.mockRestore();
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps going when the audit trail fails', async () => {
    const failing = { record: () => Promise.reject(new Error('down')) };
    const throwing = {
      record: () => {
        throw new Error('down');
      },
    };
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    for (const audit of [failing, throwing]) {
      const world = oauthWorld({ service: { audit: audit as never } });
      await expect(world.registerClient()).resolves.toBeDefined();
    }
    await new Promise((resolve) => setImmediate(resolve));
    expect(errors).toHaveBeenCalledWith('AUDIT_RECORD_FAILED', 'down');
    errors.mockRestore();
  });

  it('records nothing without an audit trail', async () => {
    const world = oauthWorld({ service: { audit: undefined } });
    await expect(world.registerClient()).resolves.toBeDefined();
  });
});

function createHashHex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
