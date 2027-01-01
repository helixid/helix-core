// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0
//
// The OAuth authorization server on the live reference server: an MCP client registers, the provider's MCP server
// is registered as a resource, the user signs in at the provider and allows the client on the Helix consent page,
// and the client gets tokens. Everything behind the routes is real: a Helix-held agent made through custody, a root
// grant signed by the user's pairwise did:key, refresh rotation, withdrawal. The service keeps its key and Helix
// hosts its did:web, so this runs with LIVE_DID_METHOD=web, like the consent live test.
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  CONSENT_PAGE_COOKIE,
  CONSENT_WITHDRAWAL_TYP,
  EnvSigner,
  derivePublicKey,
  generateKeyPair,
  publicKeyBytesToJwk,
  signOAuthLoginAssertion,
  signRequest,
} from '../../src/index.js';
import { LIVE_HEDERA_TIMEOUT_MS, resetLiveTestDatabase, startLiveApi, type LiveApi } from '../utils/liveApi.js';

const MCP = 'https://mcp.live-shop.example/mcp';
const LOGIN = 'https://live-shop.example/login';
const REDIRECT = 'http://127.0.0.1:7777/callback';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');

describe.skipIf(process.env['LIVE_DID_METHOD'] !== 'web')('OAuth authorization server live integration', () => {
  let api: LiveApi;

  beforeAll(async () => {
    await resetLiveTestDatabase();
    api = await startLiveApi();
  });

  afterAll(async () => {
    await api?.stop();
  });

  const json = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: any }> => {
    const res = await fetch(`${api.baseUrl}${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: res.status, body: await res.json() };
  };
  const admin = (method: string, path: string, body?: unknown): Promise<{ status: number; body: any }> =>
    json(method, path, body, { 'x-admin-api-key': api.adminApiKey });
  const formPost = async (path: string, fields: Record<string, string>): Promise<{ status: number; body: any }> => {
    const res = await fetch(`${api.baseUrl}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    });
    return { status: res.status, body: await res.json() };
  };
  const cookieOf = (res: Response, name: string): string => {
    const found = res.headers.getSetCookie().find((cookie) => cookie.startsWith(`${name}=`));
    expect(found, `${name} cookie`).toBeDefined();
    return found!.split(';')[0]!;
  };
  const local = (url: string): string => url.replace(/^https?:\/\/[^/]+/, api.baseUrl);

  it('signs a user in through the consent page, issues verifiable tokens, rotates refresh tokens, and stops at withdrawal', async () => {
    // A service whose key stays with it, its did:web hosted by Helix.
    const keys = generateKeyPair();
    const publicKeyJwk = publicKeyBytesToJwk(Buffer.from(derivePublicKey(keys.privateKey), 'hex'));
    const created = await admin('POST', '/v1/services', { keyCustody: 'self', didHosting: 'helix', publicKeyJwk, name: 'live-oauth-shop', domain: 'live-shop.example', requiredScopes: ['orders:read'] });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    const serviceDid = (created.body.did ?? created.body.service?.did) as string;
    const serviceSigner = new EnvSigner({ did: serviceDid, envVar: 'K', env: { K: keys.privateKey } });

    // Discovery, the provider's resource registration, and an MCP client registering itself.
    const metadata = await json('GET', '/.well-known/oauth-authorization-server');
    expect(metadata.status).toBe(200);
    expect(metadata.body).toMatchObject({ issuer: api.baseUrl, token_endpoint: `${api.baseUrl}/oauth/token`, code_challenge_methods_supported: ['S256'] });
    const resource = await admin('POST', '/v1/oauth/resources', { serviceDid, resource: MCP, loginUrl: LOGIN, displayName: 'Live shop orders', scopes: ['orders:read'] });
    expect(resource.status, JSON.stringify(resource.body)).toBe(201);
    expect((await json('POST', '/v1/oauth/resources', { serviceDid, resource: MCP, loginUrl: LOGIN, scopes: ['orders:read'] })).status).toBe(403);
    const registered = await json('POST', '/oauth/register', { client_name: 'Live MCP Client', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] });
    expect(registered.status, JSON.stringify(registered.body)).toBe(201);
    const clientId = registered.body.client_id as string;

    // The browser: authorize, sent to the provider's login with its cookie.
    const authorizeQuery = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, code_challenge_method: 'S256', resource: MCP, scope: 'orders:read', state: 'live-state' });
    const started = await fetch(`${api.baseUrl}/oauth/authorize?${authorizeQuery}`, { redirect: 'manual' });
    expect(started.status).toBe(303);
    const login = new URL(started.headers.get('location')!);
    expect(`${login.origin}${login.pathname}`).toBe(LOGIN);
    const authorizationId = login.searchParams.get('helix_authorization')!;
    const browserCookie = cookieOf(started, `helix_oauth_${authorizationId}`);

    // The provider signed its user in and sends the browser back with a login assertion; the consent page opens.
    const assertion = await signOAuthLoginAssertion(serviceSigner, { authorizationId, serviceUserId: 'live-oauth-user', audience: metadata.body.authorization_endpoint + '/login' });
    const back = await fetch(`${api.baseUrl}/oauth/authorize/login?assertion=${encodeURIComponent(assertion)}`, { headers: { cookie: browserCookie }, redirect: 'manual' });
    expect(back.status, await back.clone().text()).toBe(303);
    const consentPath = back.headers.get('location')!;
    expect(consentPath).toMatch(/^\/consent\//);
    const consentCookie = cookieOf(back, CONSENT_PAGE_COOKIE);
    const page = await fetch(`${api.baseUrl}${consentPath}`, { headers: { cookie: consentCookie } });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('data-testid="consent-client"');
    expect(html).toContain('Live MCP Client');
    const field = (name: string): string => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;
    const approved = await fetch(`${api.baseUrl}${consentPath}/approve`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: consentCookie },
      body: new URLSearchParams({ pageToken: field('pageToken'), grantDigest: field('grantDigest'), duration: 'window', scope: 'orders:read' }).toString(),
      redirect: 'manual',
    });
    expect(approved.status, await approved.clone().text()).toBe(303);
    // Back from the consent form, a page forwards the browser to the client (a redirect would be held by the
    // consent page's form-action 'self'): its link names the callback.
    const done = await fetch(local(approved.headers.get('location')!), { headers: { cookie: browserCookie }, redirect: 'manual' });
    expect(done.status).toBe(200);
    const forwardPage = await done.text();
    expect(forwardPage).toContain('<meta http-equiv="refresh" content="0; url=');
    const callback = new URL(/<a class="button" href="([^"]+)" data-testid="oauth-return-link">/.exec(forwardPage)![1]!.replace(/&amp;/g, '&'));
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT);
    expect(callback.searchParams.get('state')).toBe('live-state');

    // The code for tokens; the access token verifies against the published JWKS.
    const token = await formPost('/oauth/token', { grant_type: 'authorization_code', code: callback.searchParams.get('code')!, code_verifier: VERIFIER, redirect_uri: REDIRECT, client_id: clientId, resource: MCP });
    expect(token.status, JSON.stringify(token.body)).toBe(200);
    expect(token.body).toMatchObject({ token_type: 'Bearer', scope: 'orders:read', refresh_token: expect.any(String) });
    const [header, payload, signature] = (token.body.access_token as string).split('.') as [string, string, string];
    const decoded = (part: string): Record<string, any> => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, any>;
    const jwks = await json('GET', '/oauth/jwks.json');
    const jwk = (jwks.body.keys as Array<Record<string, string>>).find((key) => key['kid'] === decoded(header)['kid']);
    expect(jwk).toBeDefined();
    const publicKey = createPublicKey({ key: { kty: jwk!['kty']!, crv: jwk!['crv']!, x: jwk!['x']! }, format: 'jwk' });
    expect(verifySignature(null, Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature, 'base64url'))).toBe(true);
    const claims = decoded(payload);
    expect(decoded(header)['typ']).toBe('at+jwt');
    expect(claims).toMatchObject({ iss: api.baseUrl, aud: MCP, client_id: clientId, helix_service: serviceDid, scope: 'orders:read' });
    // The agent is a Helix-held custody agent, and the grant behind the token a consent grant the user signed.
    expect(claims['act'].sub).toMatch(/^did:web:/);
    const agentCredentials = await admin('GET', `/v1/agents/${encodeURIComponent(claims['act'].sub)}/credentials`);
    expect(agentCredentials.status, JSON.stringify(agentCredentials.body)).toBe(200);
    const consent = await json('GET', `/v1/consent/requests/${consentPath.split('/')[2]}`);
    expect(consent.body).toMatchObject({ status: 'approved' });
    expect(consent.body.hop.id).toBe(claims['helix_grant']);
    expect(consent.body.hop.issuer).toMatch(/^did:key:z6Mk/);

    // Introspection has no authorizer on the reference server.
    expect((await formPost('/oauth/introspect', { token: token.body.access_token })).status).toBe(401);

    // Refresh rotates; the old refresh token is spent.
    const refreshed = await formPost('/oauth/token', { grant_type: 'refresh_token', refresh_token: token.body.refresh_token, client_id: clientId });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(refreshed.body.refresh_token).not.toBe(token.body.refresh_token);

    // The service withdraws the consent: the next refresh is refused.
    const withdrawn = await json('POST', '/v1/consent/withdrawals', {
      request: await signRequest({ consentId: consent.body.consentId }, serviceSigner, CONSENT_WITHDRAWAL_TYP, `${api.baseUrl}/v1/consent/withdrawals`),
    });
    expect(withdrawn.status, JSON.stringify(withdrawn.body)).toBe(200);
    const refused = await formPost('/oauth/token', { grant_type: 'refresh_token', refresh_token: refreshed.body.refresh_token, client_id: clientId });
    expect(refused.status).toBe(400);
    expect(refused.body).toMatchObject({ error: 'invalid_grant' });

    // The management routes list the binding the sign-in made, under the admin key.
    const bindings = await admin('GET', `/v1/oauth/resources/${resource.body.id}/bindings`);
    expect(bindings.status, JSON.stringify(bindings.body)).toBe(200);
  }, LIVE_HEDERA_TIMEOUT_MS);
});
