// Copyright 2026 DgVerse LLP
// Consent requests Helix makes itself for OAuth clients: the same checks as a service's signed request, an
// unverified client on the page, and a page session started without a consent pass.
import { describe, expect, it } from 'vitest';
import { renderConsentPage } from '../../../../src/routes/consent/page.js';
import { serviceUserRefOf } from '../../../../src/services/consent/user-key.service.js';
import type { HostedConsentRequestInput } from '../../../../src/services/consent/consent.service.js';
import { AGENT, API, SERVICE, consentWorld } from './harness.js';

const hosted = (now: number, overrides: Partial<HostedConsentRequestInput> = {}): HostedConsentRequestInput => ({
  serviceDid: SERVICE.did,
  serviceUserId: 'user-1',
  agentDid: AGENT.did,
  scopes: ['orders:read'],
  validUntil: new Date(now + 86400_000),
  display: { serviceName: 'Shop orders', logoUrl: 'https://shop.example/logo.png' },
  client: { name: 'Claude Desktop', redirectHost: '127.0.0.1:7777' },
  returnUrl: `${API}/oauth/authorize/consented?authorization=abc`,
  ...overrides,
});

describe('hosted consent requests', () => {
  it('stores a pending request for the service user, branded by the registration, with the client unverified', async () => {
    const world = consentWorld();
    const created = await world.consent.createHostedRequest(hosted(world.now()), 'req');
    expect(created).toMatchObject({ status: 'pending', authorizationUrl: `${API}/consent/${created.id}` });
    const row = await world.repo.findRequest(created.id);
    expect(row).toMatchObject({
      serviceDid: SERVICE.did,
      serviceUserRef: serviceUserRefOf(SERVICE.did, 'user-1'),
      agentDid: AGENT.did,
      returnUrl: `${API}/oauth/authorize/consented?authorization=abc`,
      display: {
        serviceName: 'Shop orders',
        logoUrl: 'https://shop.example/logo.png',
        agentName: 'Claude Desktop',
        client: { name: 'Claude Desktop', redirectHost: '127.0.0.1:7777', verified: false },
      },
    });
    expect(row?.grant).toMatchObject({ invoker: AGENT.did, invocationTarget: SERVICE.did, parentCapability: SERVICE.did, allowedAction: ['orders:read'] });
    await world.audit.flush();
    expect(world.audit.ofType('consent.requested')).toHaveLength(1);
  });

  it('answers at once with a live grant that covers it, unless told not to', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:refund'] }) });
    const reused = await world.consent.createHostedRequest(hosted(world.now()), 'req');
    expect(reused).toMatchObject({ status: 'approved', consentId: approved.consentId });
    const fresh = await world.consent.createHostedRequest(hosted(world.now(), { reuseLiveGrant: false }), 'req');
    expect(fresh.status).toBe('pending');
  });

  it.each([
    ['an unknown service', { serviceDid: 'did:web:nobody.example:services:zz' }, 'CONSENT_SERVICE_UNKNOWN'],
    ['no scopes', { scopes: [] }, 'CONSENT_REQUEST_INVALID'],
    ['a window past the maximum', { validUntil: new Date(Date.now() + 2 * 365 * 86400_000) }, 'CONSENT_REQUEST_INVALID'],
    ['no user', { serviceUserId: '' }, 'CONSENT_REQUEST_INVALID'],
    ['an unnamed client', { client: { name: '', redirectHost: 'x' } }, 'CONSENT_REQUEST_INVALID'],
    ['an http logo', { display: { serviceName: 'Shop', logoUrl: 'http://shop.example/logo.png' } }, 'CONSENT_REQUEST_INVALID'],
    ['a return URL that is no URL', { returnUrl: 'not a url' }, 'CONSENT_REQUEST_INVALID'],
  ])('refuses %s', async (_label, overrides, code) => {
    const world = consentWorld();
    await expect(world.consent.createHostedRequest(hosted(world.now(), overrides as Partial<HostedConsentRequestInput>), 'req')).rejects.toMatchObject({ code });
  });

  it('applies the agent scope check', async () => {
    const world = consentWorld({ agentScopes: { [AGENT.did]: ['orders:refund'] } });
    await expect(world.consent.createHostedRequest(hosted(world.now()), 'req')).rejects.toMatchObject({ code: 'CONSENT_GRANT_SCOPE_NOT_ALLOWED' });
  });

  it('starts the page session of a hosted request, and the user approves it on the page', async () => {
    const world = consentWorld();
    const created = await world.consent.createHostedRequest(hosted(world.now()), 'req');
    const started = await world.consent.startHostedPage(created.id);
    expect(started.pageUrl).toBe(`${API}/consent/${created.id}`);
    const opened = await world.consent.openPage(created.id, { cookieToken: started.pageToken });
    expect(opened.kind).toBe('page');
    if (opened.kind !== 'page') return;
    expect(opened.agentName).toBe('Claude Desktop');
    expect(opened.serviceName).toBe('Shop orders');
    const html = renderConsentPage(opened, `/consent/${created.id}`);
    expect(html).toContain('data-testid="consent-client"');
    expect(html).toContain('(an unverified app)');
    expect(html).toContain('127.0.0.1:7777');
    const approved = await world.consent.approve(
      created.id,
      { cookieToken: started.pageToken, formToken: started.pageToken, grantDigest: opened.request.grantDigest, duration: 'window' },
      'req',
    );
    expect(approved.hop.credentialSubject).toMatchObject({ invoker: AGENT.did, invocationTarget: SERVICE.did, allowedAction: ['orders:read'] });
    expect(await world.consent.result(created.id)).toMatchObject({ status: 'approved', consentId: approved.consentId });
  });

  it('never starts a page session for a service’s own request, or a closed one', async () => {
    const world = consentWorld();
    const own = await world.consent.createRequest(await world.requestJws({}), 'req');
    await expect(world.consent.startHostedPage(own.id)).rejects.toMatchObject({ code: 'CONSENT_PASS_INVALID', httpStatus: 403 });
    const created = await world.consent.createHostedRequest(hosted(world.now()), 'req');
    world.advance(601);
    await expect(world.consent.startHostedPage(created.id)).rejects.toMatchObject({ code: 'CONSENT_REQUEST_CLOSED' });
    await expect(world.consent.startHostedPage('nope')).rejects.toMatchObject({ code: 'CONSENT_REQUEST_NOT_FOUND' });
  });

  it('keeps a service from claiming to be an OAuth client in its own display', async () => {
    const world = consentWorld();
    const own = await world.consent.createRequest(await world.requestJws({ display: { serviceName: 'Shop', client: { name: 'x', redirectHost: 'y', verified: false } } }), 'req');
    expect((await world.repo.findRequest(own.id))?.display).toEqual({ serviceName: 'Shop' });
  });

  it('renders no client note for a service’s own request', async () => {
    const world = consentWorld();
    const own = await world.consent.createRequest(await world.requestJws({}), 'req');
    const page = await world.openPage(own.id);
    expect(renderConsentPage(page, `/consent/${own.id}`)).not.toContain('consent-client');
  });

  it('escapes the client name on the page', async () => {
    const world = consentWorld();
    const created = await world.consent.createHostedRequest(hosted(world.now(), { client: { name: '<script>x</script>', redirectHost: 'evil.example' } }), 'req');
    const started = await world.consent.startHostedPage(created.id);
    const opened = await world.consent.openPage(created.id, { cookieToken: started.pageToken });
    if (opened.kind !== 'page') throw new Error('expected the page');
    const html = renderConsentPage(opened, `/consent/${created.id}`);
    expect(html).not.toContain('<script>x</script>');
    expect(html).toContain('&lt;script&gt;x&lt;/script&gt;');
  });
});
