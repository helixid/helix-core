// Copyright 2026 DgVerse LLP
// The OAuth authorization server over HTTP, end to end with the real consent service and page: register, register a
// resource, authorize, the provider's login, the consent page and its Allow click, the code, tokens, introspection,
// refresh, revocation, and the management routes.
import { createHash } from 'node:crypto';
import Fastify, { type FastifyInstance, type LightMyRequestResponse } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HelixError } from '../../../src/core/index.js';
import { errorHandler } from '../../../src/middleware/errorHandler.js';
import consentRoutes from '../../../src/routes/consent/index.js';
import oauthAuthorizationServerRoutes, { readClientCredentials, readCookies, type OAuthRouteOptions } from '../../../src/routes/oauth/index.js';
import { OAuthRepository } from '../../../src/repositories/oauth.repository.js';
import { CONSENT_PAGE_COOKIE } from '../../../src/services/consent/consent.service.js';
import { createOAuthSigningKey } from '../../../src/services/oauth/oauth-keys.js';
import { oauthConsentPort, oauthGrantPort } from '../../../src/services/oauth/oauth-adapters.js';
import { OAuthError } from '../../../src/services/oauth/oauth-validation.js';
import { OAuthService, signOAuthLoginAssertion, type OAuthAgentPort, type OAuthServiceOptions } from '../../../src/services/oauth/oauth.service.js';
import { API, OTHER_SERVICE, SERVICE, consentWorld, type ConsentWorld } from '../services/consent/harness.js';

const ADMIN = 'admin-key-for-oauth-tests';
const MCP = 'https://mcp.shop.example/mcp';
const REDIRECT = 'http://127.0.0.1:7777/callback';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

interface Served {
  app: FastifyInstance;
  world: ConsentWorld;
  oauth: OAuthService;
  agents: Map<string, boolean>;
}

async function serve(options: { routes?: Partial<OAuthRouteOptions>; service?: Partial<OAuthServiceOptions> } = {}): Promise<Served> {
  const world = consentWorld();
  const agents = new Map<string, boolean>();
  const agentPort: OAuthAgentPort = {
    create: async () => {
      const did = `did:web:helix.example:agents:${(agents.size + 1).toString(16).padStart(4, '0')}`;
      agents.set(did, true);
      return did;
    },
    ensureScopes: async () => undefined,
    isActive: async (did) => agents.get(did) === true,
    revoke: async (did) => void agents.set(did, false),
  };
  const oauth = new OAuthService({
    repo: new OAuthRepository(),
    signingKey: createOAuthSigningKey({
      NODE_ENV: 'test',
      HELIX_SIGNING_KEY: '1'.repeat(64),
      AUDIT_RECORDER_SIGNING_KEY: undefined,
      HELIX_OAUTH_SIGNING_KEY: '9'.repeat(64),
      HELIX_OAUTH_SIGNER_DID: undefined,
      HELIX_OAUTH_SIGNING_KID: undefined,
      HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: undefined,
    }),
    issuer: API,
    resolveDid: world.resolve,
    agents: agentPort,
    grants: oauthGrantPort({ credentials: world.credentials, consent: world.consent, clock: world.now }),
    consent: oauthConsentPort(world.consent),
    serviceOf: async (did) => world.known[did],
    audit: world.audit,
    clock: world.now,
    ...options.service,
  });
  app = Fastify();
  app.setErrorHandler(errorHandler);
  await app.register(consentRoutes, { consent: world.consent, userKeys: world.userKeys, adminApiKey: ADMIN });
  await app.register(oauthAuthorizationServerRoutes, {
    oauth,
    consent: world.consent,
    adminApiKey: ADMIN,
    authorizeIntrospection: (request) => {
      const did = request.headers['x-test-service'];
      if (typeof did !== 'string') throw new Error('no service');
      return did;
    },
    ...options.routes,
  });
  return { app, world, oauth, agents };
}

/** The `name=value` pairs of every Set-Cookie header. */
const setCookies = (response: LightMyRequestResponse): Record<string, string> => {
  const header = response.headers['set-cookie'];
  const list = header === undefined ? [] : Array.isArray(header) ? header : [header];
  return Object.fromEntries(list.map((cookie) => cookie.split(';')[0]!.split('=') as [string, string]));
};
const rawSetCookie = (response: LightMyRequestResponse): string => {
  const header = response.headers['set-cookie'];
  return Array.isArray(header) ? header.join('\n') : (header ?? '');
};
const form = (fields: Record<string, string | string[]>): string => {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(fields)) for (const one of Array.isArray(value) ? value : [value]) params.append(name, one);
  return params.toString();
};
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const pathOf = (url: string): string => {
  const parsed = new URL(url, API);
  return `${parsed.pathname}${parsed.search}`;
};
/**
 * Back from the consent page, the browser is forwarded by a page (meta refresh and a link), not a redirect: a browser
 * holds a redirect after the page's form post to its `form-action 'self'`, and the client is on another origin.
 */
const forwardedTo = (done: LightMyRequestResponse): URL => {
  expect(done.statusCode).toBe(200);
  expect(done.headers['content-security-policy']).toContain("form-action 'self'");
  expect(done.headers['cache-control']).toBe('no-store');
  expect(done.headers['referrer-policy']).toBe('no-referrer');
  expect(done.body).toContain('data-testid="oauth-return"');
  const href = /<a class="button" href="([^"]+)" data-testid="oauth-return-link">/.exec(done.body)![1]!;
  const refresh = /<meta http-equiv="refresh" content="0; url=([^"]+)">/.exec(done.body)![1]!;
  expect(refresh).toBe(href);
  return new URL(href.replace(/&amp;/g, '&'));
};

async function setUp(served: Served, clientOverrides: Record<string, unknown> = {}) {
  const registered = await served.app.inject({
    method: 'POST',
    url: '/oauth/register',
    payload: { client_name: 'Claude Desktop', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], ...clientOverrides },
  });
  expect(registered.statusCode).toBe(201);
  const client = registered.json() as { client_id: string; client_secret?: string };
  const resource = await served.app.inject({
    method: 'POST',
    url: '/v1/oauth/resources',
    headers: { 'x-admin-api-key': ADMIN },
    payload: { serviceDid: SERVICE.did, resource: MCP, loginUrl: 'https://shop.example/login', displayName: 'Shop orders', scopes: ['orders:read', 'orders:refund'] },
  });
  expect(resource.statusCode).toBe(201);
  return { client, resource: resource.json() as { id: string } };
}

const authorizeUrl = (clientId: string, overrides: Record<string, string> = {}): string =>
  `/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, code_challenge_method: 'S256', resource: MCP, scope: 'orders:read', state: 'xyz', ...overrides })}`;

/** Through the browser: authorize, the provider's login, the consent page and Allow; the client's callback URL. */
async function browserSignIn(served: Served, clientId: string, userId = 'user-1'): Promise<{ callback: URL; authorizationId: string; consentPage?: string }> {
  const { app: server, world, oauth } = served;
  const started = await server.inject({ method: 'GET', url: authorizeUrl(clientId) });
  expect(started.statusCode).toBe(303);
  const login = new URL(started.headers.location as string);
  expect(`${login.origin}${login.pathname}`).toBe('https://shop.example/login');
  const authorizationId = login.searchParams.get('helix_authorization')!;
  const browserCookie = `helix_oauth_${authorizationId}=${setCookies(started)[`helix_oauth_${authorizationId}`]}`;
  expect(rawSetCookie(started)).toMatch(/Path=\/oauth\/authorize; HttpOnly; SameSite=Lax; Max-Age=\d+/);

  const assertion = await signOAuthLoginAssertion(SERVICE.signer, { authorizationId, serviceUserId: userId, audience: oauth.endpoints.login }, world.now());
  const back = await server.inject({ method: 'GET', url: `/oauth/authorize/login?assertion=${encodeURIComponent(assertion)}`, headers: { cookie: browserCookie } });
  expect(back.statusCode).toBe(303);
  const next = back.headers.location as string;
  if (!next.startsWith('/consent/')) return { callback: new URL(next), authorizationId };

  // The Helix consent page, opened by the session the login just started.
  const consentCookie = `${CONSENT_PAGE_COOKIE}=${setCookies(back)[CONSENT_PAGE_COOKIE]}`;
  expect(rawSetCookie(back)).toContain(`Path=${next}`);
  const page = await server.inject({ method: 'GET', url: next, headers: { cookie: consentCookie } });
  expect(page.statusCode).toBe(200);
  const html = page.body;
  const pageToken = /name="pageToken" value="([^"]+)"/.exec(html)![1]!;
  const grantDigest = /name="grantDigest" value="([^"]+)"/.exec(html)![1]!;
  const approved = await server.inject({
    method: 'POST',
    url: `${next}/approve`,
    headers: { ...FORM, cookie: consentCookie },
    payload: form({ pageToken, grantDigest, duration: 'window', scope: ['orders:read'] }),
  });
  expect(approved.statusCode).toBe(303);
  const consented = approved.headers.location as string;
  expect(consented.startsWith(`${API}/oauth/authorize/consented?authorization=${authorizationId}`)).toBe(true);
  const done = await server.inject({ method: 'GET', url: pathOf(consented), headers: { cookie: browserCookie } });
  const callback = forwardedTo(done);
  expect(rawSetCookie(done)).toContain(`helix_oauth_${authorizationId}=; Path=/oauth/authorize; HttpOnly; SameSite=Lax; Max-Age=0`);
  return { callback, authorizationId, consentPage: html };
}

const tokenRequest = (server: FastifyInstance, fields: Record<string, string>, headers: Record<string, string> = {}) =>
  server.inject({ method: 'POST', url: '/oauth/token', headers: { ...FORM, ...headers }, payload: form(fields) });

// Each test drives whole browser flows through the real consent service: allow more than the 5 s default on slow disks.
describe('OAuth authorization server routes', { timeout: 60_000 }, () => {
  it('runs a whole sign-in through the browser and the consent page, then tokens, introspection, refresh and revocation', async () => {
    const served = await serve();
    const { client } = await setUp(served);
    const { callback, consentPage } = await browserSignIn(served, client.client_id);
    expect(consentPage).toContain('data-testid="consent-client"');
    expect(consentPage).toContain('Claude Desktop');
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT);
    expect(callback.searchParams.get('state')).toBe('xyz');
    expect(callback.searchParams.get('iss')).toBe(API);
    const code = callback.searchParams.get('code')!;

    const token = await tokenRequest(served.app, { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT, client_id: client.client_id, resource: MCP });
    expect(token.statusCode).toBe(200);
    expect(token.headers['cache-control']).toBe('no-store');
    expect(token.headers['access-control-allow-origin']).toBe('*');
    const tokens = token.json() as { access_token: string; refresh_token: string; scope: string; token_type: string };
    expect(tokens).toMatchObject({ token_type: 'Bearer', scope: 'orders:read' });
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;
    expect(claims).toMatchObject({ aud: MCP, iss: API, helix_service: SERVICE.did, client_id: client.client_id });
    // The grant behind the token is a real consent grant the user signed.
    expect(await served.world.credentials.storedCredential(claims['helix_grant'] as string)).toMatchObject({ status: 'active' });

    const introspected = await served.app.inject({ method: 'POST', url: '/oauth/introspect', headers: { ...FORM, 'x-test-service': SERVICE.did }, payload: form({ token: tokens.access_token }) });
    expect(introspected.json()).toMatchObject({ active: true, scope: 'orders:read', aud: MCP });
    const elsewhere = await served.app.inject({ method: 'POST', url: '/oauth/introspect', headers: { ...FORM, 'x-test-service': OTHER_SERVICE.did }, payload: form({ token: tokens.access_token }) });
    expect(elsewhere.json()).toEqual({ active: false });

    const refreshed = await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id });
    expect(refreshed.statusCode).toBe(200);
    const next = refreshed.json() as { refresh_token: string };
    const reused = await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id });
    expect(reused.statusCode).toBe(400);
    expect(reused.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: next.refresh_token, client_id: client.client_id })).json()).toMatchObject({ error: 'invalid_grant' });

    const revoked = await served.app.inject({ method: 'POST', url: '/oauth/revoke', headers: FORM, payload: form({ token: tokens.access_token, client_id: client.client_id }) });
    expect(revoked.statusCode).toBe(200);
  });

  it('signs the same user in again without the consent page, and stops refreshes once the user withdraws', async () => {
    const served = await serve();
    const { client } = await setUp(served);
    const first = await browserSignIn(served, client.client_id);
    const firstTokens = (
      await tokenRequest(served.app, { grant_type: 'authorization_code', code: first.callback.searchParams.get('code')!, code_verifier: VERIFIER, redirect_uri: REDIRECT, client_id: client.client_id })
    ).json() as { access_token: string; refresh_token: string };
    const again = await browserSignIn(served, client.client_id);
    expect(again.consentPage).toBeUndefined();
    expect(again.callback.searchParams.get('code')).toBeTruthy();

    const grantId = JSON.parse(Buffer.from(firstTokens.access_token.split('.')[1]!, 'base64url').toString('utf8'))['helix_grant'] as string;
    await served.world.consent.withdrawConsentById(grantId, 'req');
    const refused = await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: firstTokens.refresh_token, client_id: client.client_id });
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
  });

  it('sends the browser back with access_denied when the user declines on the consent page', async () => {
    const served = await serve();
    const { client } = await setUp(served);
    const started = await served.app.inject({ method: 'GET', url: authorizeUrl(client.client_id) });
    const authorizationId = new URL(started.headers.location as string).searchParams.get('helix_authorization')!;
    const browserCookie = `helix_oauth_${authorizationId}=${setCookies(started)[`helix_oauth_${authorizationId}`]}`;
    const assertion = await signOAuthLoginAssertion(SERVICE.signer, { authorizationId, serviceUserId: 'user-1', audience: served.oauth.endpoints.login }, served.world.now());
    const back = await served.app.inject({ method: 'GET', url: `/oauth/authorize/login?assertion=${encodeURIComponent(assertion)}`, headers: { cookie: browserCookie } });
    const consentPath = back.headers.location as string;
    const consentCookie = `${CONSENT_PAGE_COOKIE}=${setCookies(back)[CONSENT_PAGE_COOKIE]}`;
    const page = await served.app.inject({ method: 'GET', url: consentPath, headers: { cookie: consentCookie } });
    const pageToken = /name="pageToken" value="([^"]+)"/.exec(page.body)![1]!;
    const denied = await served.app.inject({ method: 'POST', url: `${consentPath}/deny`, headers: { ...FORM, cookie: consentCookie }, payload: form({ pageToken }) });
    const done = await served.app.inject({ method: 'GET', url: pathOf(denied.headers.location as string), headers: { cookie: browserCookie } });
    const callback = forwardedTo(done);
    expect(callback.searchParams.get('error')).toBe('access_denied');
    expect(callback.searchParams.get('state')).toBe('xyz');
  });

  it('shows an HTML error page for a request it cannot send back, and a login from another browser', async () => {
    const served = await serve();
    const { client } = await setUp(served);
    const bad = await served.app.inject({ method: 'GET', url: authorizeUrl(client.client_id, { redirect_uri: 'https://evil.example/cb' }) });
    expect(bad.statusCode).toBe(400);
    expect(bad.headers['content-type']).toContain('text/html');
    expect(bad.headers['content-security-policy']).toContain("default-src 'none'");
    expect(bad.body).toContain('oauth-error-invalid_request');

    const started = await served.app.inject({ method: 'GET', url: authorizeUrl(client.client_id) });
    const authorizationId = new URL(started.headers.location as string).searchParams.get('helix_authorization')!;
    const assertion = await signOAuthLoginAssertion(SERVICE.signer, { authorizationId, serviceUserId: 'user-1', audience: served.oauth.endpoints.login }, served.world.now());
    const stranger = await served.app.inject({ method: 'GET', url: `/oauth/authorize/login?assertion=${encodeURIComponent(assertion)}` });
    expect(stranger.statusCode).toBe(403);
    expect(stranger.body).toContain('another browser');

    const redirected = await served.app.inject({ method: 'GET', url: authorizeUrl(client.client_id, { scope: 'orders:delete' }) });
    expect(redirected.statusCode).toBe(303);
    expect(new URL(redirected.headers.location as string).searchParams.get('error')).toBe('invalid_scope');

    const consented = await served.app.inject({ method: 'GET', url: '/oauth/authorize/consented?authorization=nope' });
    expect(consented.statusCode).toBe(404);
  });

  it('marks the browser cookies Secure when asked', async () => {
    const served = await serve({ routes: { secureCookie: true } });
    const { client } = await setUp(served);
    const started = await served.app.inject({ method: 'GET', url: authorizeUrl(client.client_id) });
    expect(rawSetCookie(started)).toContain('; Secure');
  });

  it('authenticates confidential clients with Basic and says how when it fails', async () => {
    const served = await serve();
    const { client } = await setUp(served, { token_endpoint_auth_method: 'client_secret_basic' });
    const { callback } = await browserSignIn(served, client.client_id);
    const code = callback.searchParams.get('code')!;
    const wrong = await tokenRequest(
      served.app,
      { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT },
      { authorization: `Basic ${Buffer.from(`${client.client_id}:wrong`).toString('base64')}` },
    );
    expect(wrong.statusCode).toBe(401);
    expect(wrong.headers['www-authenticate']).toBe('Basic realm="helix-oauth"');
    expect(wrong.json()).toMatchObject({ error: 'invalid_client' });
    const right = await tokenRequest(
      served.app,
      { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT },
      { authorization: `Basic ${Buffer.from(`${encodeURIComponent(client.client_id)}:${encodeURIComponent(client.client_secret!)}`).toString('base64')}` },
    );
    expect(right.statusCode).toBe(200);
  });

  it('refuses token requests that are not forms, carry a secret in the form, or name no client', async () => {
    const served = await serve();
    const { client } = await setUp(served);
    const json = await served.app.inject({ method: 'POST', url: '/oauth/token', payload: { grant_type: 'refresh_token' } });
    expect(json.statusCode).toBe(400);
    expect(json.json()).toMatchObject({ error: 'invalid_request' });
    const post = await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: 'x', client_id: client.client_id, client_secret: 's' });
    expect(post.statusCode).toBe(401);
    expect(post.headers['www-authenticate']).toBeUndefined();
    const nobody = await tokenRequest(served.app, { grant_type: 'refresh_token', refresh_token: 'x' });
    expect(nobody.json()).toMatchObject({ error: 'invalid_client' });
    const twice = await tokenRequest(served.app, { grant_type: ['refresh_token', 'refresh_token'] as unknown as string, client_id: client.client_id });
    expect(twice.json()).toMatchObject({ error: 'invalid_request' });
    const revokeJson = await served.app.inject({ method: 'POST', url: '/oauth/revoke', payload: { token: 'x' } });
    expect(revokeJson.json()).toMatchObject({ error: 'invalid_request' });
  });

  it('refuses introspection without the calling service’s credentials, or without a hook at all', async () => {
    const served = await serve();
    const anonymous = await served.app.inject({ method: 'POST', url: '/oauth/introspect', headers: FORM, payload: form({ token: 'x' }) });
    expect(anonymous.statusCode).toBe(401);
    expect(anonymous.headers['www-authenticate']).toBe('Basic realm="helix-oauth"');
    await app!.close();
    const unhooked = await serve({ routes: { authorizeIntrospection: undefined } });
    const refused = await unhooked.app.inject({ method: 'POST', url: '/oauth/introspect', headers: { ...FORM, 'x-test-service': SERVICE.did }, payload: form({ token: 'x' }) });
    expect(refused.statusCode).toBe(401);
  });

  it('serves discovery and the keys to any origin, and answers preflights', async () => {
    const served = await serve();
    const metadata = await served.app.inject({ method: 'GET', url: '/.well-known/oauth-authorization-server' });
    expect(metadata.statusCode).toBe(200);
    expect(metadata.headers['access-control-allow-origin']).toBe('*');
    expect(metadata.json()).toMatchObject({ issuer: API, token_endpoint: `${API}/oauth/token`, registration_endpoint: `${API}/oauth/register` });
    const jwks = await served.app.inject({ method: 'GET', url: '/oauth/jwks.json' });
    expect((jwks.json() as { keys: unknown[] }).keys).toHaveLength(1);
    const preflight = await served.app.inject({ method: 'OPTIONS', url: '/oauth/register', headers: { origin: 'https://inspector.example', 'access-control-request-method': 'POST' } });
    expect(preflight.statusCode).toBe(204);
    expect(preflight.headers['access-control-allow-origin']).toBe('*');
    expect(preflight.headers['access-control-allow-headers']).toContain('authorization');
    const refused = await served.app.inject({ method: 'POST', url: '/oauth/register', payload: { redirect_uris: ['http://evil.example/cb'] } });
    expect(refused.statusCode).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_redirect_uri' });
  });

  it('can leave CORS to the host, and registration closed', async () => {
    const served = await serve({ routes: { cors: false }, service: { registrationEnabled: false } });
    const metadata = await served.app.inject({ method: 'GET', url: '/.well-known/oauth-authorization-server' });
    expect(metadata.headers['access-control-allow-origin']).toBeUndefined();
    expect(metadata.json()).not.toHaveProperty('registration_endpoint');
    expect((await served.app.inject({ method: 'POST', url: '/oauth/register', payload: {} })).statusCode).toBe(404);
    expect((await served.app.inject({ method: 'OPTIONS', url: '/oauth/token' })).statusCode).toBe(404);
  });
});

describe('OAuth management routes', () => {
  it('manages resource registrations and connected agents with the admin key', async () => {
    const served = await serve();
    const { client, resource } = await setUp(served);
    const admin = { 'x-admin-api-key': ADMIN };
    const listed = await served.app.inject({ method: 'GET', url: `/v1/oauth/resources?serviceDid=${encodeURIComponent(SERVICE.did)}`, headers: admin });
    expect(listed.json()).toMatchObject({ resources: [{ id: resource.id, resource: MCP, revokedAt: null }] });
    const read = await served.app.inject({ method: 'GET', url: `/v1/oauth/resources/${resource.id}`, headers: admin });
    expect(read.json()).toMatchObject({ id: resource.id, serviceDid: SERVICE.did, scopes: ['orders:read', 'orders:refund'] });
    const patched = await served.app.inject({ method: 'PATCH', url: `/v1/oauth/resources/${resource.id}`, headers: admin, payload: { displayName: 'Orders' } });
    expect(patched.json()).toMatchObject({ displayName: 'Orders' });

    await browserSignIn(served, client.client_id);
    const bindings = await served.app.inject({ method: 'GET', url: `/v1/oauth/resources/${resource.id}/bindings`, headers: admin });
    const [binding] = (bindings.json() as { bindings: Array<{ id: string; agentDid: string; clientId: string }> }).bindings;
    expect(binding).toMatchObject({ clientId: client.client_id });
    expect(binding).not.toHaveProperty('serviceUserRef');
    expect((await served.app.inject({ method: 'DELETE', url: `/v1/oauth/bindings/${binding!.id}`, headers: admin })).statusCode).toBe(204);
    expect(served.agents.get(binding!.agentDid)).toBe(false);
    expect((await served.app.inject({ method: 'DELETE', url: `/v1/oauth/bindings/${binding!.id}`, headers: admin })).statusCode).toBe(404);

    expect((await served.app.inject({ method: 'DELETE', url: `/v1/oauth/resources/${resource.id}`, headers: admin })).statusCode).toBe(204);
    expect((await served.app.inject({ method: 'GET', url: `/v1/oauth/resources/${resource.id}`, headers: admin })).json()).toMatchObject({ revokedAt: expect.any(String) });
  });

  it('refuses without the admin key, and without a service DID', async () => {
    const served = await serve();
    const { resource } = await setUp(served);
    expect((await served.app.inject({ method: 'GET', url: `/v1/oauth/resources?serviceDid=${SERVICE.did}` })).statusCode).toBe(403);
    expect((await served.app.inject({ method: 'GET', url: `/v1/oauth/resources/${resource.id}`, headers: { 'x-admin-api-key': 'wrong' } })).statusCode).toBe(403);
    const noService = await served.app.inject({ method: 'GET', url: '/v1/oauth/resources', headers: { 'x-admin-api-key': ADMIN } });
    expect(noService.statusCode).toBe(400);
    expect(noService.json()).toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
    const invalid = await served.app.inject({ method: 'POST', url: '/v1/oauth/resources', headers: { 'x-admin-api-key': ADMIN }, payload: { serviceDid: SERVICE.did, resource: 'nope' } });
    expect(invalid.json()).toMatchObject({ error: { code: 'OAUTH_RESOURCE_INVALID' } });
    expect((await served.app.inject({ method: 'GET', url: '/v1/oauth/resources/unknown', headers: { 'x-admin-api-key': ADMIN } })).statusCode).toBe(404);
  });

  it('asks a host’s own authorize hook, with what each request would do', async () => {
    const authorize = vi.fn(async (_request: unknown, action: { serviceDid: string }) => {
      if (action.serviceDid !== SERVICE.did) throw new HelixError('ACCOUNT_FORBIDDEN', 'not yours', 403);
    });
    const served = await serve({ routes: { authorize, adminApiKey: undefined } });
    const created = await served.app.inject({
      method: 'POST',
      url: '/v1/oauth/resources',
      payload: { serviceDid: SERVICE.did, resource: MCP, loginUrl: 'https://shop.example/login', displayName: 'Shop', scopes: ['orders:read'] },
    });
    expect(created.statusCode).toBe(201);
    const id = (created.json() as { id: string }).id;
    await served.app.inject({ method: 'GET', url: `/v1/oauth/resources/${id}` });
    await served.app.inject({ method: 'GET', url: `/v1/oauth/resources?serviceDid=${encodeURIComponent(SERVICE.did)}` });
    expect(authorize.mock.calls.map((call) => call[1])).toEqual([
      { action: 'createResource', serviceDid: SERVICE.did },
      { action: 'readResource', serviceDid: SERVICE.did, resourceId: id },
      { action: 'listResources', serviceDid: SERVICE.did },
    ]);
    const other = await served.app.inject({ method: 'GET', url: `/v1/oauth/resources?serviceDid=${encodeURIComponent(OTHER_SERVICE.did)}` });
    expect(other.statusCode).toBe(403);
  });
});

describe('OAuth route helpers', () => {
  it('reads every cookie once', () => {
    expect(readCookies('a=1; b=two%20words; a=3; c; =x; d=%E0%A4%A')).toEqual({ a: '1', b: 'two words', d: undefined });
    expect(readCookies(['a=1', 'b=2'])).toEqual({ a: '1', b: '2' });
    expect(readCookies(undefined)).toEqual({});
  });

  it('reads client credentials from Basic (form-encoded parts) or client_id', () => {
    const basic = (value: string): string => `Basic ${Buffer.from(value).toString('base64')}`;
    expect(readClientCredentials(basic('my+client:s%3Acret'), {})).toEqual({ clientId: 'my client', clientSecret: 's:cret', method: 'client_secret_basic' });
    expect(readClientCredentials(undefined, { client_id: 'abc' })).toEqual({ clientId: 'abc', method: 'none' });
    expect(readClientCredentials(basic('abc:s'), { client_id: 'abc' })).toMatchObject({ clientId: 'abc' });
    for (const [header, body] of [
      [basic('abc:s'), { client_id: 'other' }],
      [basic('nocolon'), {}],
      [basic(':s'), {}],
      [basic('%E0%A4%A:s'), {}],
      [undefined, {}],
      [undefined, { client_id: '' }],
      [undefined, { client_id: 'a', client_secret: 's' }],
    ] as const) {
      expect(() => readClientCredentials(header, body)).toThrow(OAuthError);
    }
  });
});
