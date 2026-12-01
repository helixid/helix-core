import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  CONSENT_LOOKUP_TYP,
  CONSENT_PASS_TYP,
  CONSENT_REQUEST_TYP,
  CONSENT_WITHDRAWAL_TYP,
  EnvSigner,
  derivePublicKey,
  didKeyDocument,
  generateKeyPair,
  publicKeyBytesToJwk,
  signRequest,
  verifyDelegationHop,
  type DidResolver,
} from '../../src/index.js';
import { HelixCustodialSigner } from '@helixid/sdk-js';
import { LIVE_HEDERA_TIMEOUT_MS, resetLiveTestDatabase, startLiveApi, type LiveApi } from '../utils/liveApi.js';

// KYA-OS story L3-H end to end on a live server: a service known to Helix asks consent for its user, the
// user approves on the consent page (its session cookie and form), the root hop is signed by the user's
// pairwise did:key, the agent renews it, the service withdraws it. The service and the agent keep their keys
// and Helix hosts their did:web, so this runs with LIVE_DID_METHOD=web (the e2e suite covers Postgres).
describe.skipIf(process.env['LIVE_DID_METHOD'] !== 'web')('User consent (L3-H) live integration', () => {
  let api: LiveApi;

  beforeAll(async () => {
    await resetLiveTestDatabase();
    api = await startLiveApi();
  });

  afterAll(async () => {
    await api?.stop();
  });

  const admin = async (method: string, path: string, body?: unknown): Promise<{ status: number; body: any }> => {
    const res = await fetch(`${api.baseUrl}${path}`, {
      method,
      headers: { 'content-type': 'application/json', 'x-admin-api-key': api.adminApiKey },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: res.status, body: await res.json() };
  };

  /** A subject whose key stays with the caller, its did:web hosted by Helix. */
  async function selfSubject(kind: 'services', body: Record<string, unknown>): Promise<{ did: string; signer: EnvSigner }> {
    const keys = generateKeyPair();
    const publicKeyJwk = publicKeyBytesToJwk(Buffer.from(derivePublicKey(keys.privateKey), 'hex'));
    const res = await admin('POST', `/v1/${kind}`, { keyCustody: 'self', didHosting: 'helix', publicKeyJwk, ...body });
    expect(res.status, JSON.stringify(res.body)).toBe(201);
    const did = (res.body.did ?? res.body.service?.did) as string;
    return { did, signer: new EnvSigner({ did, envVar: 'K', env: { K: keys.privateKey } }) };
  }

  const post = async (path: string, request: string): Promise<{ status: number; body: any }> => {
    const res = await fetch(`${api.baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request }) });
    return { status: res.status, body: await res.json() };
  };

  it('a consent approved on the page is signed by the user did:key, renews, and is withdrawn under that key', async () => {
    const service = await selfSubject('services', { name: 'live-consent-shop', domain: 'shop.example', requiredScopes: ['read:orders'] });
    // An agent whose key Helix holds: it signs its lookup through the generic sign route.
    const created_agent = await admin('POST', '/v1/agents', { name: 'Live Consent Agent', scopes: ['read:orders'], keyCustody: 'helix' });
    expect(created_agent.status, JSON.stringify(created_agent.body)).toBe(201);
    const agent = { did: created_agent.body.did as string, signer: new HelixCustodialSigner({ apiUrl: api.baseUrl, did: created_agent.body.did, subject: 'agent', adminApiKey: api.adminApiKey }) };
    const grant = {
      validUntil: new Date(Date.now() + 3_600_000).toISOString(),
      credentialSubject: { invoker: agent.did, invocationTarget: service.did, parentCapability: service.did, allowedAction: ['read:orders'] },
    };
    const created = await post('/v1/consent/requests', await signRequest({ serviceUserId: 'live-user', grant }, service.signer, CONSENT_REQUEST_TYP, `${api.baseUrl}/v1/consent/requests`));
    expect(created.status, JSON.stringify(created.body)).toBe(201);

    // Without the service's pass the page only says to start at the service.
    const pageUrl = created.body.authorizationUrl.replace(/^https?:\/\/[^/]+/, api.baseUrl);
    expect((await fetch(pageUrl)).status).toBe(403);
    // The service logged its user in and hands them over with a pass: it starts the page session, then the page loads.
    const pass = await signRequest(
      { consentRequestId: created.body.id, serviceUserId: 'live-user', exp: Math.floor(Date.now() / 1000) + 60 },
      service.signer,
      CONSENT_PASS_TYP,
      created.body.authorizationUrl,
    );
    const arrival = await fetch(`${pageUrl}?pass=${encodeURIComponent(pass)}`, { redirect: 'manual' });
    expect(arrival.status).toBe(303);
    const cookie = String(arrival.headers.get('set-cookie')).split(';')[0]!;
    const page = await fetch(pageUrl, { headers: { cookie } });
    expect(page.status).toBe(200);
    const html = await page.text();
    const field = (name: string): string => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;
    const approve = await fetch(`${api.baseUrl}/consent/${created.body.id}/approve`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ pageToken: field('pageToken'), grantDigest: field('grantDigest'), duration: '1h', scope: 'read:orders' }).toString(),
    });
    expect(approve.status, await approve.clone().text()).toBe(200);

    const result = (await (await fetch(`${api.baseUrl}/v1/consent/requests/${created.body.id}`)).json()) as { status: string; consentId: string; hop: Record<string, any> };
    expect(result.status).toBe('approved');
    expect(result.hop.issuer).toMatch(/^did:key:z6Mk/);
    const didKeyOnly = (async (did: string) => didKeyDocument(did)) as unknown as DidResolver;
    expect(await verifyDelegationHop(result.hop, didKeyOnly)).toMatchObject({ ok: true, issuer: result.hop.issuer, invoker: agent.did });
    // One grant, valid as long as the user chose (an hour), and the agent can read it back.
    expect(Math.abs(Date.parse(result.hop.validUntil) - (Date.now() + 3_600_000))).toBeLessThan(60_000);
    const lookup = (): Promise<{ status: number; body: any }> =>
      signRequest({ serviceDid: service.did, serviceUserId: 'live-user' }, agent.signer, CONSENT_LOOKUP_TYP, `${api.baseUrl}/v1/consent/grants`).then((jws) => post('/v1/consent/grants', jws));
    const found = await lookup();
    expect(found.status, JSON.stringify(found.body)).toBe(200);
    expect(found.body.grants.map((hop: { id: string }) => hop.id)).toEqual([result.hop.id]);

    const withdrawn = await post('/v1/consent/withdrawals', await signRequest({ consentId: result.consentId }, service.signer, CONSENT_WITHDRAWAL_TYP, `${api.baseUrl}/v1/consent/withdrawals`));
    expect(withdrawn.status, JSON.stringify(withdrawn.body)).toBe(200);
    expect(withdrawn.body.revoked).toEqual([result.hop.id]);
    const list = (await (await fetch(result.hop.credentialStatus.statusListCredential.replace(/^https?:\/\/[^/]+/, api.baseUrl))).json()) as { issuer: string };
    expect(list.issuer).toBe(result.hop.issuer);
    expect((await lookup()).body.grants).toEqual([]);
    // The revoked grant has not reached its end yet: the key stays to keep its list signed.
    expect((await admin('POST', '/v1/consent/keys/shred', {})).body.shredded).toEqual([]);
  }, LIVE_HEDERA_TIMEOUT_MS);
});
