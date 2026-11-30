// Copyright 2026 DgVerse LLP
// KYA-OS story L3-C over HTTP: POST /v1/revocations, GET /v1/events/revocations (SSE) and its webhook registry,
// the signed status-list routes, and the RevocationSignalPublisher's delivery (buses, RFC 8935 push, replay).
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { kyaos } from '@helixid/sdk-js';
import {
  DEFAULT_STATUS_LIST_ID,
  EnvSigner,
  ErrorCode,
  derivePublicKey,
  publicKeyToMultibase,
  signDataIntegrity,
  statusListIdFor,
  type DIDDocument,
} from '../../../src/core/index.js';
import type { DidResolver } from '../../../src/core/credentials/index.js';
import { errorHandler } from '../../../src/middleware/errorHandler.js';
import { VcRepository } from '../../../src/repositories/vc.repository.js';
import { TestAuditTrail } from '../../utils/TestAuditTrail.js';
import { StatusListPublisher, StatusListService } from '../../../src/services/status-lists/status-list.service.js';
import { RevocationService } from '../../../src/services/revocation/revocation.service.js';
import { InProcessSignalBus, RedisSignalBus, RevocationSignalPublisher, type RedisPubSubLike, type RevocationEvent } from '../../../src/services/revocation/signal-publisher.js';
import revocationRoutes from '../../../src/routes/revocations/index.js';
import eventRoutes from '../../../src/routes/events/index.js';
import statusListRoutes, { LINK_COPY_REQUEST_TYP, STATUS_ENTRY_REQUEST_TYP } from '../../../src/routes/status-list/index.js';
import { signRequest } from '../../../src/services/consent/signed-request.js';
import { testDidDocument } from '../../utils/didDocuments.js';

const API = 'https://api.helix.test';
const ADMIN = 'admin-key';
const HELIX_KEY = '3'.repeat(64);
const OWNER_KEY = '4'.repeat(64);
const helixDid = `did:key:${publicKeyToMultibase(derivePublicKey(HELIX_KEY))}`;
const ownerDid = `did:key:${publicKeyToMultibase(derivePublicKey(OWNER_KEY))}`;
const helixSigner = new EnvSigner({ did: helixDid, envVar: 'K', env: { K: HELIX_KEY } });
const ownerSigner = new EnvSigner({ did: ownerDid, envVar: 'K', env: { K: OWNER_KEY } });
const documents: Record<string, DIDDocument> = {
  [helixDid]: testDidDocument(helixDid, derivePublicKey(HELIX_KEY)),
  [ownerDid]: testDidDocument(ownerDid, derivePublicKey(OWNER_KEY)),
};
const resolve = (async (did: string) => documents[did] ?? null) as unknown as DidResolver;

interface Stack {
  app: FastifyInstance;
  repo: VcRepository;
  statusLists: StatusListService;
  signals: RevocationSignalPublisher;
  revocations: RevocationService;
  credentialId: string;
}

async function stack(options: { listen?: boolean; heartbeatMs?: number; signerFor?: boolean; maxParamLength?: number; signedEntryClaims?: false; storeLink?: (link: unknown, signerDid: string, requestId: string) => Promise<{ id: string; stored: boolean }> } = {}): Promise<Stack> {
  const repo = new VcRepository();
  const audit = new TestAuditTrail();
  const publisher = new StatusListPublisher({
    repo,
    helixIssuerDid: helixDid,
    apiBaseUrl: API,
    signerFor: async (did) => (did === helixDid ? helixSigner : undefined),
    resolveDid: resolve,
  });
  const signals = new RevocationSignalPublisher({ signer: helixSigner, audit });
  const statusLists = new StatusListService({ publisher, repo, audit, signals });
  const revocations = new RevocationService({ repo, statusLists, resolveDid: resolve, audience: `${API}/v1/revocations` });
  const entry = await statusLists.statusEntryFor(helixDid);
  // A link Helix signed under a first link the owner signed: the owner, an ancestor issuer, may revoke it.
  const rootEntry = await statusLists.statusEntryFor(helixDid);
  await repo.createVc({
    vcId: 'urn:zcap:root-1',
    subjectDid: helixDid,
    subjectType: 'agent',
    statusListIndex: Number(rootEntry.statusListIndex),
    expiresAt: null,
    issuerDid: ownerDid,
    vcType: 'DelegationCredential',
    vcJson: { type: ['VerifiableCredential', 'DelegationCredential'], issuer: ownerDid, credentialSubject: { invoker: helixDid }, credentialStatus: rootEntry },
  });
  const credentialId = 'urn:zcap:link-1';
  await repo.createVc({
    vcId: credentialId,
    subjectDid: 'did:key:z6MkAgent',
    subjectType: 'agent',
    statusListIndex: Number(entry.statusListIndex),
    expiresAt: null,
    issuerDid: helixDid,
    vcType: 'DelegationCredential',
    parentVcId: 'urn:zcap:root-1',
    vcJson: { type: ['VerifiableCredential', 'DelegationCredential'], issuer: helixDid, credentialSubject: { invoker: 'did:key:z6MkAgent' }, credentialStatus: entry },
  });
  const app = Fastify({ logger: false, ...(options.maxParamLength === undefined ? {} : { routerOptions: { maxParamLength: options.maxParamLength } }) });
  app.setErrorHandler(errorHandler);
  await app.register(statusListRoutes, {
    prefix: '/v1/status-list',
    statusLists,
    adminApiKey: ADMIN,
    ...(options.signedEntryClaims === false
      ? {}
      : { signedEntryClaims: { resolveDid: resolve, apiBaseUrl: API, mayClaim: (did: string) => did === ownerDid, ...(options.storeLink === undefined ? {} : { storeLink: options.storeLink }) } }),
  });
  await app.register(revocationRoutes, {
    prefix: '/v1/revocations',
    revocations,
    adminApiKey: ADMIN,
    ...(options.signerFor === false ? {} : { signerFor: async (did: string) => (did === ownerDid ? ownerSigner : helixSigner) }),
  });
  await app.register(eventRoutes, { prefix: '/v1/events', signals, adminApiKey: ADMIN, ...(options.heartbeatMs === undefined ? {} : { heartbeatMs: options.heartbeatMs }) });
  if (options.listen) await app.listen({ port: 0, host: '127.0.0.1' });
  else await app.ready();
  return { app, repo, statusLists, signals, revocations, credentialId };
}

const apps: FastifyInstance[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

describe('POST /v1/revocations', () => {
  let s: Stack;
  beforeEach(async () => {
    s = await stack();
    apps.push(s.app);
  });

  it('accepts a request the revoker signed, with no API key', async () => {
    const request = await s.revocations.signRequest(s.credentialId, ownerSigner);
    const res = await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: { request } });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ credentialId: s.credentialId, revoker: ownerDid, revoked: [s.credentialId] });
    const again = await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: { request: await s.revocations.signRequest(s.credentialId, ownerSigner) } });
    expect(again.statusCode).toBe(409);
  });

  it('signs for a custodial revoker with the admin API key, and refuses without it', async () => {
    expect((await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: { credentialId: s.credentialId, revoker: ownerDid } })).statusCode).toBe(403);
    const res = await s.app.inject({ method: 'POST', url: '/v1/revocations', headers: { 'x-admin-api-key': ADMIN }, payload: { credentialId: s.credentialId, revoker: ownerDid } });
    expect(res.statusCode).toBe(200);
    expect(res.json().revoker).toBe(ownerDid);
  });

  it('refuses a body that is neither form, or both', async () => {
    const both = await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: { request: 'a.b.c', credentialId: 'x', revoker: ownerDid } });
    expect(both.json().error.code).toBe(ErrorCode.REVOCATION_REQUEST_INVALID);
    expect((await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: {} })).statusCode).toBe(400);
    expect((await s.app.inject({ method: 'POST', url: '/v1/revocations', payload: { request: 'x.y.z' } })).json().error.code).toBe(ErrorCode.REVOCATION_REQUEST_INVALID);
    const plain = await stack({ signerFor: false });
    apps.push(plain.app);
    const res = await plain.app.inject({ method: 'POST', url: '/v1/revocations', headers: { 'x-admin-api-key': ADMIN }, payload: { credentialId: plain.credentialId, revoker: ownerDid } });
    expect(res.json().error.message).toMatch(/signs for no revoker/);
  });
});

describe('status-list routes', () => {
  let s: Stack;
  beforeEach(async () => {
    s = await stack();
    apps.push(s.app);
  });

  it('serves the signed list with no-cache and an ETag, and 304 for a match', async () => {
    const res = await s.app.inject({ method: 'GET', url: `/v1/status-list/${DEFAULT_STATUS_LIST_ID}` });
    expect(res.statusCode).toBe(200);
    expect(res.headers['cache-control']).toBe('no-cache');
    expect(res.headers['content-type']).toMatch(/application\/vc\+json/);
    const read = await kyaos.verifier.readBitstringStatusList(res.json(), { resolveDid: resolve as never });
    expect(read.issuer).toBe(helixDid);
    const cached = await s.app.inject({ method: 'GET', url: `/v1/status-list/${DEFAULT_STATUS_LIST_ID}`, headers: { 'if-none-match': res.headers['etag'] as string } });
    expect(cached.statusCode).toBe(304);
    expect((await s.app.inject({ method: 'GET', url: '/v1/status-list/unknown' })).statusCode).toBe(404);
  });

  it('lets a self-custody issuer read its list unsigned and hand it back signed', async () => {
    await s.statusLists.claimStatusListEntry(ownerDid);
    const listId = statusListIdFor(ownerDid, helixDid);
    expect((await s.app.inject({ method: 'GET', url: `/v1/status-list/${listId}` })).statusCode).toBe(503);
    const unsigned = await s.app.inject({ method: 'GET', url: `/v1/status-list/${listId}/unsigned` });
    expect(unsigned.headers['cache-control']).toBe('no-store');
    const signed = await signDataIntegrity(unsigned.json(), ownerSigner);
    const put = await s.app.inject({ method: 'PUT', url: `/v1/status-list/${listId}`, payload: signed });
    expect(put.statusCode).toBe(200);
    expect((await s.app.inject({ method: 'GET', url: `/v1/status-list/${listId}` })).json().issuer).toBe(ownerDid);
    expect((await s.app.inject({ method: 'PUT', url: `/v1/status-list/${listId}`, payload: { ...signed, issuer: helixDid } })).statusCode).toBe(400);
  });

  it('hands a self-custody issuer an entry on its own list, with the admin API key only', async () => {
    expect((await s.app.inject({ method: 'POST', url: '/v1/status-list/entries', payload: { issuer: ownerDid } })).statusCode).toBe(403);
    const entry = await s.app.inject({ method: 'POST', url: '/v1/status-list/entries', headers: { 'x-admin-api-key': ADMIN }, payload: { issuer: ownerDid } });
    expect(entry.statusCode).toBe(201);
    expect(entry.json()).toMatchObject({ type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '0', statusListCredential: `${API}/v1/status-list/${statusListIdFor(ownerDid, helixDid)}` });
    expect((await s.app.inject({ method: 'POST', url: '/v1/status-list/entries', headers: { 'x-admin-api-key': ADMIN }, payload: { issuer: 'nope' } })).statusCode).toBe(400);
  });

  it('hands an agent an entry on its own list for a request it signs, and nobody an entry on another\'s', async () => {
    const audience = `${API}/v1/status-list/entries`;
    const claim = async (jws: string) => s.app.inject({ method: 'POST', url: '/v1/status-list/entries', payload: { request: jws } });
    const first = await claim(await signRequest({}, ownerSigner, STATUS_ENTRY_REQUEST_TYP, audience));
    expect(first.statusCode).toBe(201);
    const list = `${API}/v1/status-list/${statusListIdFor(ownerDid, helixDid)}`;
    expect(first.json()).toMatchObject({ type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '0', statusListCredential: list });
    // The entry is always on the signer's own list, whatever else the request names.
    const second = await claim(await signRequest({ issuer: helixDid }, ownerSigner, STATUS_ENTRY_REQUEST_TYP, audience));
    expect(second.json()).toMatchObject({ statusListIndex: '1', statusListCredential: list });
    // A DID this deployment does not know as an agent keeps no list here.
    const stranger = await claim(await signRequest({}, helixSigner, STATUS_ENTRY_REQUEST_TYP, audience));
    expect(stranger.statusCode).toBe(403);
    expect(stranger.json().error.code).toBe(ErrorCode.REVOCATION_FORBIDDEN);
    // Another kind of request, another route's request, a request used twice, or one signed by another key.
    expect((await claim(await signRequest({}, ownerSigner, 'kya-os-revocation+jwt', audience))).statusCode).toBe(400);
    expect((await claim(await signRequest({}, ownerSigner, STATUS_ENTRY_REQUEST_TYP, `${API}/v1/revocations`))).statusCode).toBe(400);
    const once = await signRequest({}, ownerSigner, STATUS_ENTRY_REQUEST_TYP, audience);
    expect((await claim(once)).statusCode).toBe(201);
    expect((await claim(once)).statusCode).toBe(400);
    const forged = await signRequest({}, { ...helixSigner, did: ownerDid, kid: ownerSigner.kid, sign: (data: Uint8Array) => helixSigner.sign(data) }, STATUS_ENTRY_REQUEST_TYP, audience);
    expect((await claim(forged)).statusCode).toBeGreaterThanOrEqual(400);
    // Both forms at once, or neither, is not a request.
    expect((await s.app.inject({ method: 'POST', url: '/v1/status-list/entries', payload: { issuer: ownerDid, request: once } })).statusCode).toBe(400);
    expect((await s.app.inject({ method: 'POST', url: '/v1/status-list/entries', payload: {} })).statusCode).toBe(400);
    // A deployment that does not take signed claims asks for the admin key.
    const closed = await stack({ signedEntryClaims: false });
    expect((await closed.app.inject({ method: 'POST', url: '/v1/status-list/entries', payload: { request: await signRequest({}, ownerSigner, STATUS_ENTRY_REQUEST_TYP, audience) } })).statusCode).toBe(403);
    expect((await closed.app.inject({ method: 'POST', url: '/v1/status-list/entries', headers: { 'x-admin-api-key': ADMIN }, payload: { request: 'a.b.c' } })).statusCode).toBe(400);
    await closed.app.close();
  });

  it('takes the copy of a link from the agent that signed it, in a request it signs', async () => {
    const audience = `${API}/v1/status-list/links`;
    const seen: Array<{ link: unknown; signerDid: string }> = [];
    const keeping = await stack({
      storeLink: async (link, signerDid) => {
        seen.push({ link, signerDid });
        return { id: 'urn:zcap:1', stored: seen.length === 1 };
      },
    });
    const send = async (jws: string) => keeping.app.inject({ method: 'POST', url: '/v1/status-list/links', payload: { request: jws } });
    const link = { id: 'urn:zcap:1', issuer: ownerDid };
    const first = await send(await signRequest({ link }, ownerSigner, LINK_COPY_REQUEST_TYP, audience));
    expect([first.statusCode, first.json()]).toEqual([201, { id: 'urn:zcap:1', stored: true }]);
    // Already kept: the same answer, as nothing new.
    const again = await send(await signRequest({ link }, ownerSigner, LINK_COPY_REQUEST_TYP, audience));
    expect([again.statusCode, again.json()]).toEqual([200, { id: 'urn:zcap:1', stored: false }]);
    expect(seen).toEqual([{ link, signerDid: ownerDid }, { link, signerDid: ownerDid }]);
    // A request of another kind, for another route, or unsigned, never reaches the store.
    expect((await send(await signRequest({ link }, ownerSigner, STATUS_ENTRY_REQUEST_TYP, audience))).statusCode).toBe(400);
    expect((await send(await signRequest({ link }, ownerSigner, LINK_COPY_REQUEST_TYP, `${API}/v1/status-list/entries`))).statusCode).toBe(400);
    expect((await keeping.app.inject({ method: 'POST', url: '/v1/status-list/links', payload: { link } })).statusCode).toBe(400);
    expect(seen).toHaveLength(2);
    await keeping.app.close();
    // A deployment that keeps no copies says so.
    const none = await s.app.inject({ method: 'POST', url: '/v1/status-list/links', payload: { request: await signRequest({ link }, ownerSigner, LINK_COPY_REQUEST_TYP, audience) } });
    expect(none.statusCode).toBe(503);
  });

  it('serves the list of an issuer whose list id is longer than 100 characters, with the router setting server.ts uses', async () => {
    // A hosted agent's did:web: its list id, `iss-` + base64url(DID), is far past Fastify's default 100-character parameter.
    const longDid = `did:web:helix.example.com:accounts:${'a1b2c3d4'.repeat(4)}:agents:${'shopping-assistant-'.repeat(3)}x`;
    const listId = statusListIdFor(longDid, helixDid);
    expect(listId.length).toBeGreaterThan(100);
    await s.statusLists.statusEntryFor(longDid);
    // Fastify's default refuses it before any route runs.
    expect((await s.app.inject({ method: 'GET', url: `/v1/status-list/${listId}` })).statusCode).toBe(414);
    const wide = await stack({ maxParamLength: 2048 });
    apps.push(wide.app);
    await wide.statusLists.statusEntryFor(longDid);
    // The route runs: the issuer has not signed its list yet (503), and its unsigned list is there to sign.
    const served = await wide.app.inject({ method: 'GET', url: `/v1/status-list/${listId}` });
    expect(served.statusCode).toBe(503);
    expect(served.json()).toMatchObject({ error: { code: ErrorCode.STATUS_LIST_UNSIGNED } });
    const unsigned = await wide.app.inject({ method: 'GET', url: `/v1/status-list/${listId}/unsigned` });
    expect(unsigned.statusCode).toBe(200);
    expect(unsigned.json().issuer).toBe(longDid);
  });

  it('creates a list with the admin API key only', async () => {
    expect((await s.app.inject({ method: 'POST', url: '/v1/status-list', payload: {} })).statusCode).toBe(403);
    const created = await s.app.inject({ method: 'POST', url: '/v1/status-list', headers: { 'x-admin-api-key': ADMIN }, payload: {} });
    expect(created.statusCode).toBe(201);
    expect(created.json().issuer).toBe(helixDid);
    const named = await s.app.inject({ method: 'POST', url: '/v1/status-list', headers: { 'x-admin-api-key': ADMIN }, payload: { listId: DEFAULT_STATUS_LIST_ID } });
    expect(named.statusCode).toBe(201);
  });
});

describe('GET /v1/events/revocations (SSE) and the webhook registry', () => {
  it('streams each revocation as an SSE event, replays what a reconnecting client missed, and keeps the stream alive', async () => {
    const s = await stack({ listen: true, heartbeatMs: 20 });
    apps.push(s.app);
    const base = `http://127.0.0.1:${(s.app.server.address() as { port: number }).port}`;
    const controller = new AbortController();
    const response = await fetch(`${base}/v1/events/revocations`, { signal: controller.signal });
    expect(response.headers.get('content-type')).toMatch(/text\/event-stream/);
    const reader = response.body!.getReader();
    const decoder = new TextDecoder();
    let text = '';
    const readUntil = async (needle: string): Promise<void> => {
      while (!text.includes(needle)) text += decoder.decode((await reader.read()).value, { stream: true });
    };
    await readUntil('retry: 2000');
    const first = await s.signals.publish('urn:uuid:first');
    await readUntil(first.id);
    expect(text).toContain(`id: ${first.id}\nevent: revocation\ndata: ${first.set}\n\n`);
    await readUntil(': keep-alive');
    controller.abort();
    await vi.waitFor(() => expect(s.signals.subscriberCount).toBe(0));
    const second = await s.signals.publish('urn:uuid:second');
    const replay = await fetch(`${base}/v1/events/revocations`, { headers: { 'last-event-id': first.id } });
    const replayReader = replay.body!.getReader();
    let replayed = '';
    while (!replayed.includes(second.id)) replayed += decoder.decode((await replayReader.read()).value, { stream: true });
    expect(replayed).toContain(`data: ${second.set}`);
    await replayReader.cancel();
    // Closing the server ends any stream still open instead of waiting on it.
    const open = await fetch(`${base}/v1/events/revocations`);
    const openReader = open.body!.getReader();
    await openReader.read();
    await s.app.close();
    apps.splice(apps.indexOf(s.app), 1);
    let done = false;
    while (!done) done = (await openReader.read()).done;
    expect(done).toBe(true);
  });

  it('registers, lists and removes push endpoints with the admin API key only', async () => {
    const s = await stack();
    apps.push(s.app);
    expect((await s.app.inject({ method: 'GET', url: '/v1/events/revocations/webhooks' })).statusCode).toBe(403);
    const added = await s.app.inject({ method: 'POST', url: '/v1/events/revocations/webhooks', headers: { 'x-admin-api-key': ADMIN }, payload: { url: 'https://svc.example/signals' } });
    expect(added.statusCode).toBe(201);
    expect(added.json()).toEqual({ webhooks: ['https://svc.example/signals'] });
    expect((await s.app.inject({ method: 'GET', url: '/v1/events/revocations/webhooks', headers: { 'x-admin-api-key': ADMIN } })).json().webhooks).toHaveLength(1);
    const bad = await s.app.inject({ method: 'POST', url: '/v1/events/revocations/webhooks', headers: { 'x-admin-api-key': ADMIN }, payload: { url: 'http://svc.example/x' } });
    expect(bad.statusCode).toBe(400);
    const removed = await s.app.inject({ method: 'DELETE', url: '/v1/events/revocations/webhooks', headers: { 'x-admin-api-key': ADMIN }, payload: { url: 'https://svc.example/signals' } });
    expect(removed.json()).toEqual({ webhooks: [] });
    const missing = await s.app.inject({ method: 'DELETE', url: '/v1/events/revocations/webhooks', headers: { 'x-admin-api-key': ADMIN }, payload: { url: 'https://svc.example/signals' } });
    expect(missing.statusCode).toBe(404);
  });
});

describe('RevocationSignalPublisher delivery', () => {
  it('pushes each SET to every webhook (RFC 8935): 202 is delivery, errors retry with backoff, 400 does not, and failures are audited', async () => {
    const audit = new TestAuditTrail();
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const calls: Array<{ url: string; type: string | null; body: string }> = [];
    const answers: Record<string, number[]> = { 'https://ok.example/s': [202], 'https://flaky.example/s': [500, 202], 'https://down.example/s': [503, 503], 'https://bad.example/s': [400] };
    const fetchStub = (async (url: string, init: RequestInit) => {
      calls.push({ url, type: new Headers(init.headers).get('content-type'), body: String(init.body) });
      if (url === 'https://throws.example/s') throw new Error('connection refused');
      return new Response(null, { status: answers[url]!.shift() ?? 500 });
    }) as unknown as typeof fetch;
    const signals = new RevocationSignalPublisher({
      signer: helixSigner,
      webhooks: ['https://ok.example/s', 'https://flaky.example/s', 'https://down.example/s', 'https://bad.example/s', 'https://throws.example/s'],
      fetch: fetchStub,
      maxAttempts: 2,
      retryDelayMs: 1,
      audit,
    });
    const event = await signals.publish('urn:uuid:c');
    await signals.drain();
    expect(calls.filter((call) => call.url === 'https://ok.example/s')).toHaveLength(1);
    expect(calls.filter((call) => call.url === 'https://flaky.example/s')).toHaveLength(2);
    expect(calls.filter((call) => call.url === 'https://bad.example/s')).toHaveLength(1);
    expect(calls[0]).toMatchObject({ type: 'application/secevent+jwt', body: event.set });
    // The operator log names the endpoint; the audit event names only the credential and the SET (no URL, no error text).
    const failures = errors.mock.calls.filter(([name]) => name === 'REVOCATION_WEBHOOK_PUSH_FAILED').map(([, url]) => url as string);
    expect(failures.sort()).toEqual(['https://bad.example/s', 'https://down.example/s', 'https://throws.example/s']);
    errors.mockRestore();
    await audit.flush();
    expect(audit.ofType('delegation.revoked')).toEqual(
      Array.from({ length: 3 }, () =>
        expect.objectContaining({
          outcome: 'failed',
          correlationId: event.id,
          action: { category: 'revocation_signal', name: 'webhook_push' },
          reason: { code: 'webhook_push_failed' },
          details: { family: 'delegation', phase: 'revoked', delegationRef: 'urn:uuid:c' },
        }),
      ),
    );
    expect(JSON.stringify(audit.events)).not.toMatch(/example\/s|connection refused/);
    expect(signals.removeWebhook('not a url')).toBe(false);
    expect(() => signals.addWebhook('nope')).toThrow(/not a URL/);
    signals.addWebhook('http://127.0.0.1:9/s');
    expect(signals.webhooks).toContain('http://127.0.0.1:9/s');
    expect(signals.issuer).toBe(helixDid);
    await signals.close();
  });

  it('replays only events after a known id, and carries events between instances over a bus', async () => {
    const bus = new InProcessSignalBus();
    const a = new RevocationSignalPublisher({ signer: helixSigner, bus, bufferSize: 2 });
    const b = new RevocationSignalPublisher({ signer: helixSigner, bus });
    await b.start();
    const seenByB: RevocationEvent[] = [];
    b.subscribe((event) => seenByB.push(event));
    const one = await a.publish('urn:uuid:1');
    const two = await a.publish('urn:uuid:2');
    const three = await a.publish('urn:uuid:3');
    expect(seenByB.map((event) => event.credentialId)).toEqual(['urn:uuid:1', 'urn:uuid:2', 'urn:uuid:3']);
    // a's buffer holds two: the first fell out, so it cannot be placed and nothing is replayed after it.
    expect(a.subscribe(() => undefined, one.id).missed).toEqual([]);
    expect(a.subscribe(() => undefined, two.id).missed.map((event) => event.id)).toEqual([three.id]);
    expect(a.subscribe(() => undefined, 'unknown').missed).toEqual([]);
    expect(a.subscribe(() => undefined).missed).toEqual([]);
  });

  it('RedisSignalBus publishes to and listens on one channel, ignoring what is not an event', async () => {
    const listeners: Array<(channel: string, message: string) => void> = [];
    const published: Array<[string, string]> = [];
    const client: RedisPubSubLike = {
      publish: async (channel, message) => {
        published.push([channel, message]);
        for (const listener of listeners) listener(channel, message);
        return 1;
      },
      subscribe: async () => 1,
      on: (_event, listener) => listeners.push(listener),
      quit: async () => 'OK',
    };
    const bus = new RedisSignalBus({ publisher: client, subscriber: client, channel: 'c' });
    const received: RevocationEvent[] = [];
    await bus.subscribe((event) => received.push(event));
    await bus.publish({ id: 'j', credentialId: 'urn:uuid:x', set: 'a.b.c' });
    for (const listener of listeners) {
      listener('other', JSON.stringify({ id: 'j2', credentialId: 'x', set: 's' }));
      listener('c', 'not json');
      listener('c', JSON.stringify({ id: 1 }));
    }
    expect(published[0]![0]).toBe('c');
    expect(received).toEqual([{ id: 'j', credentialId: 'urn:uuid:x', set: 'a.b.c' }]);
    await bus.close();
    expect(new RedisSignalBus({ publisher: client, subscriber: client })).toBeDefined();
  });
});
