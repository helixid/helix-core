// Copyright 2026 DgVerse LLP
// KYA-OS story L3-H: the consent API and the consent page at authorizationUrl, over HTTP. The page sets
// its session (cookie + form token); only a form post carrying both makes Helix sign as the user.
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { errorHandler } from '../../../src/middleware/errorHandler.js';
import consentRoutes, { readCookie } from '../../../src/routes/consent/index.js';
import { CONSENT_PAGE_CSP, escapeHtml, formatUtc, renderConsentOutcome, renderConsentPage, renderReturnToApp, renderStartAtService } from '../../../src/routes/consent/page.js';
import { CONSENT_PAGE_COOKIE } from '../../../src/services/consent/consent.service.js';
import { AGENT, API, SERVICE, consentWorld, type ConsentWorld } from '../services/consent/harness.js';

const ADMIN = 'admin-key';
let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

let served: ConsentWorld;

async function serve(world: ConsentWorld, secureCookie?: boolean): Promise<FastifyInstance> {
  served = world;
  app = Fastify();
  app.setErrorHandler(errorHandler);
  await app.register(consentRoutes, { consent: world.consent, userKeys: world.userKeys, adminApiKey: ADMIN, ...(secureCookie === undefined ? {} : { secureCookie }) });
  return app;
}

/** A form post; a list sends its field once per value, as ticked checkboxes do. */
const form = (fields: Record<string, string | string[]>): string => {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(fields)) for (const one of Array.isArray(value) ? value : [value]) params.append(name, one);
  return params.toString();
};
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** The browser arriving from the service's redirect: the pass starts the session, then the clean page loads with its cookie. */
async function openPage(server: FastifyInstance, id: string, userId = 'user-1') {
  const arrival = await server.inject({ method: 'GET', url: `/consent/${id}?pass=${encodeURIComponent(await served.passFor(id, userId))}` });
  expect(arrival.statusCode).toBe(303);
  expect(arrival.headers.location).toBe(`/consent/${id}`);
  const cookie = String(arrival.headers['set-cookie']).split(';')[0]!;
  const page = await server.inject({ method: 'GET', url: `/consent/${id}`, headers: { cookie } });
  const token = /name="pageToken" value="([^"]+)"/.exec(page.body)![1]!;
  const digest = /name="grantDigest" value="([^"]+)"/.exec(page.body)![1]!;
  return { arrival, page, cookie, token, digest };
}

describe('consent routes', () => {
  it('runs request → page → click → result over HTTP', async () => {
    const world = consentWorld();
    const server = await serve(world);
    const created = await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({ display: { serviceName: 'Shop <b>&</b>' } }) } });
    expect(created.statusCode).toBe(201);
    const { id, authorizationUrl } = created.json() as { id: string; authorizationUrl: string };
    expect(authorizationUrl).toBe(`${API}/consent/${id}`);
    const { arrival, page, cookie, token, digest } = await openPage(server, id);
    expect(page.statusCode).toBe(200);
    expect(page.headers['content-type']).toMatch(/text\/html/);
    expect(page.headers['content-security-policy']).toMatch(/frame-ancestors 'none'/);
    expect(page.headers['x-frame-options']).toBe('DENY');
    expect(page.headers['cache-control']).toBe('no-store');
    expect(arrival.headers['set-cookie']).toMatch(new RegExp(`^${CONSENT_PAGE_COOKIE}=.+; Path=/consent/${id}; HttpOnly; SameSite=Lax$`));
    // The page itself sets no new session: the reload keeps the one the pass started.
    expect(page.headers['set-cookie']).toBeUndefined();
    expect(page.body).toContain('Shop &lt;b&gt;&amp;&lt;/b&gt;');
    // Each scope asked for is a box, ticked to start with, that belongs to the Allow form.
    expect(page.body).toContain('<input type="checkbox" name="scope" value="orders:read" form="consent-approve-form" checked data-testid="consent-scope-orders:read"> <code>orders:read</code>');
    expect(page.body).toContain(escapeHtml(AGENT.did));
    expect(page.body).not.toContain('<script');
    // The user chooses how long: one radio per choice, none ticked for them, all inside the Allow form.
    expect([...page.body.matchAll(/name="duration" value="([^"]+)" required data-testid="consent-duration-\1"/g)].map((match) => match[1])).toEqual(['once', '1h', 'window']);
    expect(page.body).not.toMatch(/type="radio"[^>]*checked/);
    expect(page.body).toMatch(/<form method="post" id="consent-approve-form"[^>]*>.*name="duration".*<\/form><form method="post" id="consent-deny-form"/s);
    expect(page.body).toContain('<button type="submit" form="consent-approve-form" class="approve" data-testid="consent-approve">Allow</button>');
    expect(page.body).toContain('<button type="submit" form="consent-deny-form" class="deny" data-testid="consent-deny">Decline</button>');
    const pending = await server.inject({ method: 'GET', url: `/v1/consent/requests/${id}` });
    expect(pending.json()).toMatchObject({ status: 'pending' });
    // Allow without a choice signs nothing; the page says so and the request stays open.
    const unchosen = await server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: { ...FORM, cookie }, payload: form({ pageToken: token, grantDigest: digest }) });
    expect(unchosen.statusCode).toBe(400);
    expect(unchosen.body).toContain('consent-error-CONSENT_DURATION_INVALID');
    const approved = await server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: { ...FORM, cookie }, payload: form({ pageToken: token, grantDigest: digest, duration: '1h', scope: 'orders:read' }) });
    expect(approved.statusCode).toBe(200);
    expect(approved.body).toContain('data-testid="consent-approved"');
    const result = await server.inject({ method: 'GET', url: `/v1/consent/requests/${id}` });
    expect(result.headers['cache-control']).toBe('no-store');
    const body = result.json() as { status: string; consentId: string; hop: { id: string; issuer: string; validUntil: string } };
    expect(body.status).toBe('approved');
    expect(body.hop.issuer).toMatch(/^did:key:/);
    expect(body.consentId).toBe(body.hop.id);
    expect(Date.parse(body.hop.validUntil)).toBe(world.now() + 3_600_000);
    // The agent reads the grant back, signed by itself; nobody renews anything.
    const lookup = await server.inject({ method: 'POST', url: '/v1/consent/grants', payload: { request: await world.lookupJws({ serviceDid: SERVICE.did, serviceUserId: 'user-1' }) } });
    expect(lookup.statusCode).toBe(200);
    expect(lookup.headers['cache-control']).toBe('no-store');
    expect(lookup.json()).toEqual({ grants: [body.hop] });
    expect((await server.inject({ method: 'POST', url: '/v1/consent/renewals', payload: { request: 'a.b.c' } })).statusCode).toBe(404);
    const withdrawal = await server.inject({ method: 'POST', url: '/v1/consent/withdrawals', payload: { request: await world.withdrawalJws({ consentId: body.consentId }) } });
    expect(withdrawal.statusCode).toBe(200);
    expect(withdrawal.json()).toEqual({ consentId: body.hop.id, userDid: body.hop.issuer, revoked: [body.hop.id] });
    const again = await server.inject({ method: 'POST', url: '/v1/consent/withdrawals', payload: { request: await world.withdrawalJws({ consentId: body.consentId }) } });
    expect(again.statusCode).toBe(409);
    expect(again.json().error.code).toBe('CONSENT_WITHDRAWN');
    expect((await server.inject({ method: 'POST', url: '/v1/consent/grants', payload: { request: await world.lookupJws({ serviceDid: SERVICE.did, serviceUserId: 'user-1' }) } })).json()).toEqual({ grants: [] });
  });

  it('signs what the user left ticked, and nothing when every box is unticked', async () => {
    const world = consentWorld({ agentNames: { [AGENT.did]: 'Travel Planner Agent' } });
    const server = await serve(world);
    const asked = { grant: world.grant({ scopes: ['orders:read', 'orders:write', 'orders:refund'] }) };
    const { id } = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws(asked) } })).json() as { id: string };
    const { page, cookie, token, digest } = await openPage(server, id);
    // The agent is named, not shown as a DID, and nothing says access renews.
    expect(page.body).toContain('<strong data-testid="consent-agent">Travel Planner Agent</strong>');
    expect(page.body).toContain('by telling Travel Planner Agent');
    expect(page.body).not.toMatch(/renews/);
    expect([...page.body.matchAll(/name="scope" value="([^"]+)"/g)].map((match) => match[1])).toEqual(['orders:read', 'orders:write', 'orders:refund']);
    const post = (fields: Record<string, string | string[]>) =>
      server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: { ...FORM, cookie }, payload: form({ pageToken: token, grantDigest: digest, duration: '1h', ...fields }) });
    const none = await post({});
    expect(none.statusCode).toBe(400);
    expect(none.body).toContain('consent-error-CONSENT_SCOPES_INVALID');
    expect((await post({ scope: ['orders:read', 'payments:write'] })).statusCode).toBe(400);
    expect((await post({ scope: ['orders:refund', 'orders:read'] })).statusCode).toBe(200);
    const result = (await server.inject({ method: 'GET', url: `/v1/consent/requests/${id}` })).json() as { hop: { credentialSubject: { allowedAction: string[] } } };
    expect(result.hop.credentialSubject.allowedAction).toEqual(['orders:read', 'orders:refund']);
  });

  it('signs nothing without the page session', async () => {
    const world = consentWorld();
    const server = await serve(world, true);
    const { id } = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({}) } })).json() as { id: string };
    const { arrival, page, cookie, token, digest } = await openPage(server, id);
    expect(arrival.headers['set-cookie']).toMatch(/; Secure$/);
    void page;
    // An API call with no cookie (what a service or script could send).
    const noCookie = await server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: FORM, payload: form({ pageToken: token, grantDigest: digest, duration: '1h', scope: 'orders:read' }) });
    expect(noCookie.statusCode).toBe(403);
    expect(noCookie.body).toContain('consent-error-CONSENT_PAGE_SESSION_INVALID');
    const json = await server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: { cookie }, payload: { pageToken: token, grantDigest: digest, duration: '1h' } });
    expect(json.statusCode).toBe(403);
    const altered = await server.inject({ method: 'POST', url: `/consent/${id}/approve`, headers: { ...FORM, cookie }, payload: form({ pageToken: token, grantDigest: 'sha256:00', duration: '1h', scope: 'orders:read' }) });
    expect(altered.statusCode).toBe(409);
    expect(altered.body).toContain('consent-error-CONSENT_GRANT_ALTERED');
    expect((await server.inject({ method: 'GET', url: `/v1/consent/requests/${id}` })).json().status).toBe('pending');
    expect(world.audit.ofType('delegation.issued')).toHaveLength(0);
  });

  it('redirects back to the service when it gave a return URL, and declines', async () => {
    const world = consentWorld();
    const server = await serve(world);
    const make = async (): Promise<string> =>
      ((await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({ returnUrl: 'https://shop.example/back?x=1' }) } })).json() as { id: string }).id;
    const one = await make();
    const first = await openPage(server, one);
    const approved = await server.inject({ method: 'POST', url: `/consent/${one}/approve`, headers: { ...FORM, cookie: first.cookie }, payload: form({ pageToken: first.token, grantDigest: first.digest, duration: 'window', scope: 'orders:read' }) });
    expect(approved.statusCode).toBe(303);
    expect(approved.headers.location).toBe(`https://shop.example/back?x=1&consent=approved&request=${one}`);
    const two = await make();
    const second = await openPage(server, two);
    const denied = await server.inject({ method: 'POST', url: `/consent/${two}/deny`, headers: { ...FORM, cookie: second.cookie }, payload: form({ pageToken: second.token }) });
    expect(denied.headers.location).toBe(`https://shop.example/back?x=1&consent=denied&request=${two}`);
    const plain = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({}) } })).json() as { id: string };
    const third = await openPage(server, plain.id);
    const declined = await server.inject({ method: 'POST', url: `/consent/${plain.id}/deny`, headers: { ...FORM, cookie: third.cookie }, payload: form({ pageToken: third.token }) });
    expect(declined.body).toContain('consent-denied');
    const again = await server.inject({ method: 'POST', url: `/consent/${plain.id}/deny`, headers: { ...FORM, cookie: third.cookie }, payload: form({ pageToken: third.token }) });
    expect(again.statusCode).toBe(410);
  });

  it('answers errors as HTML on the page and JSON on the API', async () => {
    const world = consentWorld();
    const server = await serve(world);
    const missing = await server.inject({ method: 'GET', url: '/consent/nope' });
    expect(missing.statusCode).toBe(404);
    expect(missing.body).toContain('consent-error-CONSENT_REQUEST_NOT_FOUND');
    expect((await server.inject({ method: 'POST', url: '/consent/nope/approve', headers: FORM, payload: '' })).statusCode).toBe(404);
    expect((await server.inject({ method: 'POST', url: '/consent/nope/deny' })).statusCode).toBe(404);
    expect((await server.inject({ method: 'GET', url: '/v1/consent/requests/nope' })).json().error.code).toBe('CONSENT_REQUEST_NOT_FOUND');
    expect((await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: {} })).statusCode).toBe(400);
    expect((await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: 'x', extra: 1 } })).statusCode).toBe(400);
    const unsigned = await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: 'a.b.c' } });
    expect(unsigned.json().error.code).toBe('CONSENT_REQUEST_INVALID');
    // An unexpected failure still reaches the error handler.
    world.consent.openPage = async () => {
      throw new Error('boom');
    };
    expect((await server.inject({ method: 'GET', url: '/consent/any' })).statusCode).toBe(500);
  });

  it('runs the shred job on the admin route only', async () => {
    const world = consentWorld();
    const server = await serve(world);
    expect((await server.inject({ method: 'POST', url: '/v1/consent/keys/shred' })).statusCode).toBe(403);
    expect((await server.inject({ method: 'POST', url: '/v1/consent/keys/shred', headers: { 'x-admin-api-key': 'wrong' } })).statusCode).toBe(403);
    const ran = await server.inject({ method: 'POST', url: '/v1/consent/keys/shred', headers: { 'x-admin-api-key': ADMIN } });
    expect(ran.json()).toEqual({ shredded: [] });
    await app?.close();
    app = Fastify();
    app.setErrorHandler(errorHandler);
    await app.register(consentRoutes, { consent: world.consent, userKeys: world.userKeys });
    expect((await app.inject({ method: 'POST', url: '/v1/consent/keys/shred', headers: { 'x-admin-api-key': ADMIN } })).statusCode).toBe(403);
  });

  it('without a pass, the page says to start at the service (a link when it gave a return URL); a bad pass is refused', async () => {
    const world = consentWorld();
    const server = await serve(world);
    const { id } = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({ returnUrl: 'https://shop.example/agent?a=1&b=2' }) } })).json() as { id: string };

    const bare = await server.inject({ method: 'GET', url: `/consent/${id}` });
    expect(bare.statusCode).toBe(403);
    expect(bare.headers['set-cookie']).toBeUndefined();
    expect(bare.headers['content-security-policy']).toBe(CONSENT_PAGE_CSP);
    expect(bare.body).toContain('data-testid="consent-start-at-service"');
    expect(bare.body).toContain('Start at Shop');
    expect(bare.body).toContain('href="https://shop.example/agent?a=1&amp;b=2"');
    expect(bare.body).not.toContain('pageToken');

    const forged = await server.inject({ method: 'GET', url: `/consent/${id}?pass=${encodeURIComponent(await world.passJws(id, { userId: 'user-2' }))}` });
    expect(forged.statusCode).toBe(403);
    expect(forged.body).toContain('consent-error-CONSENT_PASS_INVALID');
    expect(forged.headers['set-cookie']).toBeUndefined();

    const { id: plain } = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({}) } })).json() as { id: string };
    expect((await server.inject({ method: 'GET', url: `/consent/${plain}` })).body).not.toContain('consent-start-link');
  });

  it("answers an agent's signed lookup of the request made for its challenge", async () => {
    const world = consentWorld();
    const server = await serve(world);
    const ref = 'start-route-0123456789';
    const ask = async () => server.inject({ method: 'POST', url: '/v1/consent/challenges', payload: { request: await world.challengeLookupJws({ serviceDid: SERVICE.did, challengeRef: ref }) } });

    expect((await ask()).statusCode).toBe(404);
    const created = (await server.inject({ method: 'POST', url: '/v1/consent/requests', payload: { request: await world.requestJws({ challengeRef: ref }) } })).json() as { id: string };
    const found = await ask();
    expect(found.statusCode).toBe(200);
    expect(found.headers['cache-control']).toBe('no-store');
    expect(found.json()).toMatchObject({ id: created.id, status: 'pending' });
    expect((await server.inject({ method: 'POST', url: '/v1/consent/challenges', payload: {} })).statusCode).toBe(400);
  });

  it('reads one cookie from a Cookie header', () => {
    expect(readCookie(undefined, 'a')).toBeUndefined();
    expect(readCookie('x=1; a=two%20words; b=3', 'a')).toBe('two words');
    expect(readCookie(['x=1', 'a=2'], 'a')).toBe('2');
    expect(readCookie('novalue; a', 'a')).toBeUndefined();
    expect(readCookie('a=%E0%A4%A', 'a')).toBeUndefined();
  });

  it('renders a logo only when the service gave one', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({ display: { logoUrl: 'https://shop.example/l.png?a=1&b="2"' } }), 'r');
    const page = await world.openPage(created.id);
    expect(renderConsentPage(page, '/consent/x')).toContain('<img src="https://shop.example/l.png?a=1&amp;b=&quot;2&quot;"');
    expect(escapeHtml(`'`)).toBe('&#39;');
    expect(SERVICE.did).toContain('did:web');
  });

  it('shows the service initial without a logo, each duration with its end time, and a badge per outcome', async () => {
    const world = consentWorld();
    const page = await world.openPage((await world.consent.createRequest(await world.requestJws({}), 'r')).id);
    const html = renderConsentPage(page, '/consent/x');
    expect(html).not.toContain('<img');
    expect(html).toContain(`<span class="party">${escapeHtml([...page.serviceName][0])}</span>`);
    expect(html).toContain('<b>Just this once</b><small>5 minutes</small>');
    const longest = page.durations[page.durations.length - 1]!;
    expect(html).toContain(`<b>Longest offered</b><small>until ${formatUtc(longest.validUntil)}</small>`);
    expect(html).toContain(`<strong data-testid="consent-window">${formatUtc(page.request.grant.validUntil)}</strong>`);
    const day = { value: '1d', label: '1 day', validUntil: Date.UTC(2026, 11, 2, 9, 5) };
    expect(renderConsentPage({ ...page, durations: [day] }, '/consent/x')).toContain('<b>1 day</b><small>until 2 Dec 2026, 09:05 UTC</small>');
    expect(formatUtc('2026-12-01T12:09:44.441Z')).toBe('1 Dec 2026, 12:09 UTC');
    expect(formatUtc('not a time')).toBe('not a time');
    expect(renderConsentOutcome('Access allowed', 'm', 'consent-approved')).toContain('<div class="badge ok">');
    expect(renderConsentOutcome('Access declined', 'm', 'consent-denied')).toContain('<div class="badge declined">');
    expect(renderConsentOutcome('Consent not given', 'm', 'consent-error-X')).toContain('<div class="badge error">');
    expect(renderStartAtService('Shop', null)).not.toContain('class="button"');
    expect(renderStartAtService('Shop', 'https://shop.example/a')).toContain('<a class="button" href="https://shop.example/a" data-testid="consent-start-link">Go to Shop</a>');
    expect(html).not.toContain('<script');
  });

  it('forwards to an app on another origin by a page, its address escaped in both the refresh and the link', () => {
    const forward = renderReturnToApp('https://app.example/cb?code=a&state=x"><script>alert(1)</script>');
    const escaped = 'https://app.example/cb?code=a&amp;state=x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;';
    expect(forward).toContain(`<meta http-equiv="refresh" content="0; url=${escaped}">`);
    expect(forward).toContain(`<a class="button" href="${escaped}" data-testid="oauth-return-link">Continue</a>`);
    expect(forward).toContain('<h1 data-testid="oauth-return">Returning you to the app</h1>');
    expect(forward).not.toContain('<script');
  });
});
