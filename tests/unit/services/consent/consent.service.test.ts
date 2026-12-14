// Copyright 2026 DgVerse LLP
// KYA-OS story L3-H: the root delegation signed by the user's did:key at consent. Request, page, click,
// renewal inside the window, withdrawal under the user's key, and crypto-shredding, over real keys.
import { describe, expect, it, vi } from 'vitest';
import {
  ErrorCode,
  HelixError,
  buildDelegationHop,
  evaluateDelegationChain,
  hashJson,
  publicKeyFromDidKey,
  rootHopInput,
  verifyDelegationHop,
  type SignedDelegationHop,
} from '../../../../src/core/index.js';
import type { DidResolver } from '../../../../src/core/credentials/index.js';
import { readUnsignedGrant } from '../../../../src/services/consent/consent.service.js';
import { CONSENT_REQUEST_TYP, signRequest } from '../../../../src/services/consent/signed-request.js';
import { serviceUserRefOf } from '../../../../src/services/consent/user-key.service.js';
import { AGENT, API, OTHER_AGENT, OTHER_SERVICE, STRANGER_SERVICE, SERVICE, consentWorld, type ConsentWorld } from './harness.js';

/** did:key alone: no lookup, no hosting. */
const didKeyOnly = (async (did: string) => {
  if (!did.startsWith('did:key:')) return null;
  const { didKeyDocument } = await import('../../../../src/core/index.js');
  return didKeyDocument(did);
}) as unknown as DidResolver;

/** A hand-off `from` signed itself in its SDK and Helix keeps a copy of: a first link no user signed. */
async function handOff(world: ConsentWorld, from: typeof AGENT, to: string): Promise<SignedDelegationHop> {
  const statusEntry = await world.statusLists.statusEntryFor(from.did);
  const link = await buildDelegationHop(
    rootHopInput({ invoker: to, invocationTarget: SERVICE.did, allowedAction: ['orders:read'], validUntil: new Date(world.now() + 3_600_000).toISOString(), statusEntry, onBehalfOf: from.did, issuerType: 'agent' }),
    from.signer,
  );
  await world.credentials.registerLink(link, from.did, world.resolve, 'r');
  return link;
}

async function refusal(promise: Promise<unknown>): Promise<HelixError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(HelixError);
    return error as HelixError;
  }
  throw new Error('expected a refusal');
}

describe('consent request → page → click (L3-H points 1–3, 7)', () => {
  it('signs the root hop with a fresh did:key that verifies from the DID alone', async () => {
    const world = consentWorld();
    const { created, approved } = await world.consentTo();
    expect(created.authorizationUrl).toBe(`${API}/consent/${created.id}`);
    expect(created.resultUrl).toBe(`${API}/v1/consent/requests/${created.id}`);
    const { hop } = approved;
    expect(hop.issuer).toMatch(/^did:key:z6Mk/);
    expect(publicKeyFromDidKey(hop.issuer)).toBeDefined();
    expect(hop.proof.verificationMethod).toBe(`${hop.issuer}#${hop.issuer.slice('did:key:'.length)}`);
    expect(hop.credentialSubject).toMatchObject({ invoker: AGENT.did, invocationTarget: SERVICE.did, parentCapability: SERVICE.did, allowedAction: ['orders:read'] });
    // The first link says who the chain acts on behalf of: the user, who issued it.
    expect(hop.credentialSubject).toMatchObject({ onBehalfOf: hop.issuer, issuerType: 'user' });
    expect(await verifyDelegationHop(hop, didKeyOnly)).toMatchObject({ ok: true, issuer: hop.issuer, invoker: AGENT.did });
    expect(evaluateDelegationChain([hop]).ok).toBe(true);
    // On the user's own list, signed by the user's own key.
    expect(await world.bitOf(hop)).toEqual({ issuer: hop.issuer, bit: false });
    // Nothing is kept about the consent but the grant: its id is the consent's, and the request row names it.
    expect(approved.consentId).toBe(hop.id);
    expect(await world.repo.findRequest(created.id)).toMatchObject({ status: 'approved', consentId: hop.id, agentDid: AGENT.did, serviceDid: SERVICE.did, serviceUserRef: serviceUserRefOf(SERVICE.did, 'user-1'), hopLifetimeSeconds: null });
    expect(JSON.stringify(await world.repo.findRequest(created.id))).not.toContain('user-1');
    // Audit: requested, the user's key generated, the hop issued by the user, approved by the user at the service.
    expect(world.audit.eventTypes).toEqual(expect.arrayContaining(['consent.requested', 'configuration.changed', 'delegation.issued', 'consent.approved']));
    const issued = world.audit.ofType('delegation.issued').at(-1)!;
    expect(issued.actor).toEqual({ kind: 'public_did', did: hop.issuer });
    expect(issued.resource).toEqual({ kind: 'public_did', did: AGENT.did });
    const approvedEvent = world.audit.ofType('consent.approved')[0]!;
    expect(approvedEvent).toMatchObject({
      actor: { did: hop.issuer },
      responsibleParty: { did: hop.issuer },
      resource: { did: SERVICE.did },
      authorization: { delegationRef: hop.id },
      details: { consentRef: created.id },
    });
    const vc = await world.vcRepo.findByVcId(hop.id);
    expect(vc).toMatchObject({ issuerDid: hop.issuer, userDid: hop.issuer, subjectDid: AGENT.did });
  });

  it('carries the caveats the service set into the signed hop', async () => {
    const world = consentWorld();
    const grant = world.grant();
    (grant['credentialSubject'] as Record<string, unknown>)['caveats'] = [{ type: 'MaxAmount', limit: '100', currency: 'EUR' }];
    const { approved } = await world.consentTo({ grant });
    expect(approved.hop.credentialSubject.caveats).toEqual([{ type: 'MaxAmount', limit: '100', currency: 'EUR' }]);
  });

  it('reuses the key within a cycle, and keeps services and users apart', async () => {
    const world = consentWorld();
    const first = await world.consentTo();
    const again = await world.consentTo({ grant: world.grant({ agent: OTHER_AGENT.did }) });
    const otherService = await world.consentTo({ grant: world.grant({ service: OTHER_SERVICE.did }) }, OTHER_SERVICE.signer);
    const otherUser = await world.consentTo({ serviceUserId: 'user-2' });
    expect(again.approved.hop.issuer).toBe(first.approved.hop.issuer);
    expect(otherService.approved.hop.issuer).not.toBe(first.approved.hop.issuer);
    expect(otherUser.approved.hop.issuer).not.toBe(first.approved.hop.issuer);
  });

  it('offers the durations that end before the service\'s own, and signs one grant valid exactly as long as chosen', async () => {
    const world = consentWorld();
    // The service asks for a day: 5 minutes and an hour end before that; a day itself is "until the service's date".
    const { approved, page } = await world.consentTo({}, SERVICE.signer, 'once');
    expect(page.durations.map((choice) => choice.value)).toEqual(['once', '1h', 'window']);
    expect(page.durations.map((choice) => choice.validUntil)).toEqual([world.now() + 300_000, world.now() + 3_600_000, page.request.windowUntil.getTime()]);
    expect(page.durations.at(-1)!.label).toBe(`Until ${page.request.grant.validUntil}`);
    expect(Date.parse(approved.hop.validUntil)).toBe(world.now() + 300_000);
    expect(Date.parse((await world.consentTo({}, SERVICE.signer, '1h')).approved.hop.validUntil)).toBe(world.now() + 3_600_000);
    expect((await world.consentTo({}, SERVICE.signer, 'window')).approved.hop.validUntil).toBe(page.request.grant.validUntil);
    // A longer choice than the service asks for is not offered; sent anyway, it stops at the service's date.
    expect(Date.parse((await world.consentTo({}, SERVICE.signer, '30d')).approved.hop.validUntil)).toBe(page.request.windowUntil.getTime());
    const month = await world.consentTo({ grant: world.grant({ windowSeconds: 40 * 86400 }) }, SERVICE.signer, '7d');
    expect(month.page.durations.map((choice) => choice.value)).toEqual(['once', '1h', '1d', '7d', '30d', 'window']);
    expect(Date.parse(month.approved.hop.validUntil)).toBe(world.now() + 7 * 86_400_000);
    const brief = await world.consentTo({ grant: world.grant({ windowSeconds: 120 }) }, SERVICE.signer, 'once');
    expect(brief.page.durations.map((choice) => choice.value)).toEqual(['window']);
    expect(Date.parse(brief.approved.hop.validUntil)).toBe(world.now() + 120_000);
    expect(page.serviceName).toBe('Shop');
    expect(page.agentName).toBe(AGENT.did);
  });

  it('signs a grant for the scopes the user left ticked, and nothing when none or a stranger is', async () => {
    const world = consentWorld();
    const asked = { grant: world.grant({ scopes: ['orders:read', 'orders:write', 'orders:refund'] }) };
    // Ticked in any order, sent twice or once: the grant lists them as they were asked for.
    const some = await world.consentTo(asked, SERVICE.signer, '1h', ['orders:refund', 'orders:read', 'orders:read']);
    expect(some.approved.hop.credentialSubject.allowedAction).toEqual(['orders:read', 'orders:refund']);
    expect(world.audit.ofType('consent.approved').at(-1)!.authorization).toMatchObject({ scopeId: 'orders:read orders:refund' });
    // A single ticked box arrives as one value, not a list; no field at all (a caller that is no page) means all asked for.
    expect((await world.consentTo(asked, SERVICE.signer, '1h', 'orders:write' as never)).approved.hop.credentialSubject.allowedAction).toEqual(['orders:write']);
    expect((await world.consentTo(asked)).approved.hop.credentialSubject.allowedAction).toEqual(['orders:read', 'orders:write', 'orders:refund']);
    const created = await world.consent.createRequest(await world.requestJws(asked), 'r');
    const page = await world.openPage(created.id);
    const click = { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: '1h' };
    for (const scopes of [[], ['payments:write'], ['orders:read', 'payments:write'], [7], 7]) {
      expect((await refusal(world.consent.approve(created.id, { ...click, scopes }, 'r'))).code).toBe(ErrorCode.CONSENT_SCOPES_INVALID);
    }
    expect((await world.repo.findRequest(created.id))!.status).toBe('pending');
    // The request already covered by a narrower grant: only a grant holding everything asked counts.
    const lookup = async (requestId: string) => world.consent.findGrants(await world.lookupJws({ requestId }));
    const narrow = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:read', 'orders:refund'] }) }), 'r');
    expect((await lookup(narrow.id)).grants.map((grant) => grant.id)).toEqual(expect.arrayContaining([some.approved.hop.id]));
    const needsWrite = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:write', 'orders:refund'] }) }), 'r');
    expect((await lookup(needsWrite.id)).grants.map((grant) => grant.id)).not.toContain(some.approved.hop.id);
  });

  it('names the agent by display, else by its registered name, else by its DID', async () => {
    const world = consentWorld({ agentNames: { [AGENT.did]: 'Travel Planner Agent' } });
    const registered = await world.consent.createRequest(await world.requestJws({}), 'r');
    expect((await world.openPage(registered.id)).agentName).toBe('Travel Planner Agent');
    const branded = await world.consent.createRequest(await world.requestJws({ display: { agentName: 'Travel bot' } }), 'r');
    expect((await world.openPage(branded.id)).agentName).toBe('Travel bot');
    const unknown = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ agent: OTHER_AGENT.did }) }), 'r');
    expect((await world.openPage(unknown.id)).agentName).toBe(OTHER_AGENT.did);
  });

  it('signs nothing until the user has chosen how long', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    const page = await world.openPage(created.id);
    const click = { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest };
    for (const duration of [undefined, '', 'forever', 3600, ['1h']]) {
      expect((await refusal(world.consent.approve(created.id, { ...click, duration }, 'r'))).code).toBe(ErrorCode.CONSENT_DURATION_INVALID);
    }
    expect((await world.repo.findRequest(created.id))!.status).toBe('pending');
    expect(world.audit.ofType('delegation.issued')).toHaveLength(0);
    await world.consent.approve(created.id, { ...click, duration: '1h' }, 'r');
  });

  it('brands the page from display, else the known service name, else the DID', async () => {
    const world = consentWorld();
    const branded = await world.consent.createRequest(await world.requestJws({ display: { serviceName: 'Shop & Co', agentName: 'Travel bot', logoUrl: 'https://shop.example/logo.png' } }), 'r');
    expect(await world.openPage(branded.id)).toMatchObject({ serviceName: 'Shop & Co', agentName: 'Travel bot' });
    const plain = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ service: OTHER_SERVICE.did }) }, OTHER_SERVICE.signer), 'r');
    expect((await world.openPage(plain.id)).serviceName).toBe(OTHER_SERVICE.did);
  });

  it('records the result: pending, then approved with the hop, or expired', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    expect(await world.consent.result(created.id)).toEqual({ id: created.id, status: 'pending', expiresAt: created.expiresAt });
    const page = await world.openPage(created.id);
    const approved = await world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: 'window' }, 'r');
    const result = await world.consent.result(created.id);
    expect(result).toEqual({ id: created.id, status: 'approved', expiresAt: created.expiresAt, consentId: approved.hop.id, hop: approved.hop });
    // Approved, the grant not yet stored (the click is still signing): the agent keeps waiting.
    const repo = world.repo as unknown as { driver: { requests: Map<string, { consentId: string | null }> } };
    repo.driver.requests.get(created.id)!.consentId = null;
    expect((await world.consent.result(created.id)).status).toBe('pending');
    repo.driver.requests.get(created.id)!.consentId = 'urn:zcap:gone';
    expect(await world.consent.result(created.id)).toEqual({ id: created.id, status: 'approved', expiresAt: created.expiresAt, consentId: 'urn:zcap:gone' });
    const late = await world.consent.createRequest(await world.requestJws({}), 'r');
    world.advance(601);
    expect((await world.consent.result(late.id)).status).toBe('expired');
    expect((await refusal(world.openPage(late.id))).code).toBe(ErrorCode.CONSENT_REQUEST_CLOSED);
    expect((await refusal(world.consent.result('nope'))).code).toBe(ErrorCode.CONSENT_REQUEST_NOT_FOUND);
    // Nothing is deleted: the row says what became of the request, however long ago.
    expect((await world.repo.findRequest(late.id))!.status).toBe('expired');
    const unanswered = await world.consent.createRequest(await world.requestJws({}), 'r');
    world.advance(100_000);
    await world.consent.createRequest(await world.requestJws({}), 'r');
    expect((await world.repo.findRequest(unanswered.id))!.status).toBe('expired');
    expect((await world.consent.result(unanswered.id)).status).toBe('expired');
    expect((await refusal(world.openPage(unanswered.id))).message).toMatch(/expired/);
    expect(await world.consent.result(created.id)).toMatchObject({ status: 'approved', consentId: 'urn:zcap:gone' });
    expect((await world.vcRepo.findByVcId(approved.hop.id))?.revokedAt ?? null).toBeNull();
  });
});

describe("the agent finds the request made for its challenge; a live grant is reused", () => {
  const REF = 'start-0123456789abcdef';

  it('answers the agent about the request made for its challenge: not yet, pending, then approved with the grant, or declined', async () => {
    const world = consentWorld();
    const ask = async (signer = AGENT.signer, ref = REF) => world.consent.findChallengeRequest(await world.challengeLookupJws({ serviceDid: SERVICE.did, challengeRef: ref }, signer));

    // Before the user logged in at the service there is no request yet.
    expect((await refusal(ask())).code).toBe(ErrorCode.CONSENT_REQUEST_NOT_FOUND);
    const created = await world.consent.createRequest(await world.requestJws({ challengeRef: REF }), 'r');
    expect(created.status).toBe('pending');
    expect(await ask()).toMatchObject({ id: created.id, status: 'pending' });
    // Only the agent the request names may read it; another agent sees nothing.
    expect((await refusal(ask(OTHER_AGENT.signer))).code).toBe(ErrorCode.CONSENT_REQUEST_NOT_FOUND);

    const page = await world.openPage(created.id);
    const approved = await world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: 'window' }, 'r');
    expect(await ask()).toMatchObject({ status: 'approved', consentId: approved.consentId, hop: approved.hop });

    const declined = await world.consent.createRequest(await world.requestJws({ challengeRef: 'start-declined-000000' }), 'r');
    const second = await world.openPage(declined.id);
    await world.consent.deny(declined.id, { cookieToken: second.pageToken, formToken: second.pageToken }, 'r');
    expect(await ask(AGENT.signer, 'start-declined-000000')).toMatchObject({ status: 'denied' });
  });

  it('refuses a lookup or a request whose challenge reference or service is not one', async () => {
    const world = consentWorld();
    for (const body of [{ serviceDid: 'nope', challengeRef: REF }, { serviceDid: SERVICE.did, challengeRef: 'short' }, { serviceDid: SERVICE.did }]) {
      expect((await refusal(world.consent.findChallengeRequest(await world.challengeLookupJws(body))))).toBeInstanceOf(HelixError);
    }
    expect((await refusal(world.consent.createRequest(await world.requestJws({ challengeRef: 'short' }), 'r'))).message).toMatch(/challengeRef/);
    expect((await refusal(world.consent.createRequest(await world.requestJws({ reuseLiveGrant: 'yes' }), 'r'))).message).toMatch(/reuseLiveGrant/);
  });

  it("answers a request at once with the user's live grant that covers it, when the service asks to reuse one", async () => {
    const world = consentWorld();
    const first = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:refund'] }) });

    const again = await world.consent.createRequest(await world.requestJws({ challengeRef: REF, reuseLiveGrant: true }), 'r-reuse');
    expect(again).toMatchObject({ status: 'approved', consentId: first.approved.consentId });
    // The agent picks it up through its challenge, with no second Allow.
    const found = await world.consent.findChallengeRequest(await world.challengeLookupJws({ serviceDid: SERVICE.did, challengeRef: REF }));
    expect(found).toMatchObject({ status: 'approved', consentId: first.approved.consentId, hop: first.approved.hop });
    expect(world.audit.events.some((event) => event.action?.name === 'reused-grant' && event.authorization?.delegationRef === first.approved.consentId)).toBe(true);

    // Another user, a scope the grant does not cover, or no request to reuse: the user is asked as usual.
    expect((await world.consent.createRequest(await world.requestJws({ serviceUserId: 'user-2', reuseLiveGrant: true }), 'r')).status).toBe('pending');
    expect((await world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:write'] }), reuseLiveGrant: true }), 'r')).status).toBe('pending');
    expect((await world.consent.createRequest(await world.requestJws({}), 'r')).status).toBe('pending');
    // A withdrawn grant is not reused.
    await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: first.approved.consentId }), 'r');
    expect((await world.consent.createRequest(await world.requestJws({ reuseLiveGrant: true }), 'r')).status).toBe('pending');
  });
});

describe("the agent's grants come back after a restart: filed under its own label at Helix", () => {
  const lookup = async (world: ConsentWorld, body: Record<string, unknown>, signer = AGENT.signer) => (await world.consent.findGrants(await world.lookupJws(body, signer))).grants.map((grant) => grant.id);
  const pickUp = async (world: ConsentWorld, ref: string, appUserId?: string, signer = AGENT.signer, name: 'appUserId' | 'forUser' = 'appUserId') =>
    world.consent.findChallengeRequest(await world.challengeLookupJws({ serviceDid: SERVICE.did, challengeRef: ref, ...(appUserId === undefined ? {} : { [name]: appUserId }) }, signer));

  it('files the label when the agent picks up an approved grant, and gives back only its live grants filed under that label', async () => {
    const world = consentWorld();
    const ref = 'start-label-000000000001';
    const created = await world.consent.createRequest(await world.requestJws({ challengeRef: ref }), 'r');
    // Pending: nothing is filed yet.
    await pickUp(world, ref, 'traveller-ada');
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([]);
    const page = await world.openPage(created.id);
    const approved = await world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: 'window' }, 'r');
    expect(await pickUp(world, ref, 'traveller-ada')).toMatchObject({ status: 'approved', consentId: approved.consentId });

    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([approved.consentId]);
    // Another label, another service, or another agent with the same label: nothing.
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-grace' })).toEqual([]);
    expect(await lookup(world, { serviceDid: OTHER_SERVICE.did, appUserId: 'traveller-ada' })).toEqual([]);
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' }, OTHER_AGENT.signer)).toEqual([]);
    // Filed once: picking it up under another label does not move it.
    await pickUp(world, ref, 'traveller-grace');
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-grace' })).toEqual([]);
    // Withdrawn: no longer given back.
    await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }), 'r');
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([]);
  });

  it('never gives back a grant nobody filed under a label, and files a reused grant under the label too', async () => {
    const world = consentWorld();
    const unlabelled = await world.consentTo();
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([]);

    // The user's live grant answers a new request at once; the agent picks it up and files it.
    const ref = 'start-label-000000000002';
    await world.consent.createRequest(await world.requestJws({ challengeRef: ref, reuseLiveGrant: true }), 'r');
    await pickUp(world, ref, 'traveller-ada');
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([unlabelled.approved.consentId]);
  });

  it('refuses a label that is not one, or a labelled lookup with no service', async () => {
    const world = consentWorld();
    expect((await refusal(world.consent.findGrants(await world.lookupJws({ appUserId: 'ada' })))).message).toMatch(/serviceDid/);
    expect((await refusal(world.consent.findGrants(await world.lookupJws({ serviceDid: SERVICE.did, appUserId: '' })))).message).toMatch(/appUserId/);
    expect((await refusal(pickUp(world, 'start-label-000000000003', 'x'.repeat(257))))).toBeInstanceOf(HelixError);
  });

  it('still reads forUser, the deprecated older name, in both directions', async () => {
    const world = consentWorld();
    const ref = 'start-label-000000000004';
    const created = await world.consent.createRequest(await world.requestJws({ challengeRef: ref }), 'r');
    const page = await world.openPage(created.id);
    const approved = await world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: 'window' }, 'r');
    // Filed under the old name: read back under either name.
    await pickUp(world, ref, 'traveller-ada', AGENT.signer, 'forUser');
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada' })).toEqual([approved.consentId]);
    expect(await lookup(world, { serviceDid: SERVICE.did, forUser: 'traveller-ada' })).toEqual([approved.consentId]);
    // Both names with the same value: accepted.
    expect(await lookup(world, { serviceDid: SERVICE.did, appUserId: 'traveller-ada', forUser: 'traveller-ada' })).toEqual([approved.consentId]);
    expect((await refusal(world.consent.findGrants(await world.lookupJws({ serviceDid: SERVICE.did, forUser: '' })))).message).toMatch(/forUser/);
  });

  it('refuses a request that gives appUserId and forUser with different values', async () => {
    const world = consentWorld();
    const ref = 'start-label-000000000005';
    await world.consent.createRequest(await world.requestJws({ challengeRef: ref }), 'r');
    const conflict = { appUserId: 'traveller-ada', forUser: 'traveller-grace' };
    const lookupRefusal = await refusal(world.consent.findGrants(await world.lookupJws({ serviceDid: SERVICE.did, ...conflict })));
    expect(lookupRefusal).toBeInstanceOf(HelixError);
    expect(lookupRefusal).toMatchObject({ code: ErrorCode.CONSENT_REQUEST_INVALID, httpStatus: 400 });
    expect(lookupRefusal.message).toMatch(/appUserId and forUser/);
    const pickUpRefusal = await refusal(world.consent.findChallengeRequest(await world.challengeLookupJws({ serviceDid: SERVICE.did, challengeRef: ref, ...conflict })));
    expect(pickUpRefusal.message).toMatch(/appUserId and forUser/);
  });
});

describe('the page opens only from the service, after its login: the consent pass', () => {
  it('without a pass or a page session, the page says to start at the service, and signs nothing', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({ returnUrl: 'https://shop.example/agent' }), 'r');

    expect(await world.consent.openPage(created.id)).toEqual({ kind: 'start-at-service', serviceName: 'Shop', returnUrl: 'https://shop.example/agent' });
    expect(await world.consent.openPage(created.id, { pass: '', cookieToken: 'guessed' })).toMatchObject({ kind: 'start-at-service' });
    // Nothing a browser can send without a pass reaches the click.
    expect((await refusal(world.consent.approve(created.id, { cookieToken: 'guessed', formToken: 'guessed', grantDigest: 'x', duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_PAGE_SESSION_INVALID);
  });

  it('a valid pass starts the page session; a reload with its cookie shows the same page; a new pass starts a new one', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');

    const first = await world.consent.openPage(created.id, { pass: await world.passJws(created.id) });
    expect(first).toMatchObject({ kind: 'page', started: true, serviceName: 'Shop' });
    if (first.kind !== 'page') throw new Error('no page');
    const reload = await world.consent.openPage(created.id, { cookieToken: first.pageToken });
    expect(reload).toMatchObject({ kind: 'page', started: false, pageToken: first.pageToken });

    const second = await world.openPage(created.id);
    expect(second.pageToken).not.toBe(first.pageToken);
    expect(await world.consent.openPage(created.id, { cookieToken: first.pageToken })).toMatchObject({ kind: 'start-at-service' });
    // The session the pass started is what the click needs.
    const approved = await world.consent.approve(created.id, { cookieToken: second.pageToken, formToken: second.pageToken, grantDigest: second.request.grantDigest, duration: 'window' }, 'r');
    expect(approved.hop.credentialSubject.invoker).toBe(AGENT.did);
  });

  it.each([
    ['signed by another service', async (w: ConsentWorld, id: string) => w.passJws(id, { signer: OTHER_SERVICE.signer }), /another service/],
    ['for another request', async (w: ConsentWorld, id: string) => w.passJws(id, { claims: { consentRequestId: 'someone-elses' } }), /another consent request/],
    ['for another user', async (w: ConsentWorld, id: string) => w.passJws(id, { userId: 'user-2' }), /another user/],
    ['with no expiry', async (w: ConsentWorld, id: string) => w.passJws(id, { claims: { exp: undefined } }), /no expiry/],
    ['living longer than two minutes', async (w: ConsentWorld, id: string) => w.passJws(id, { ttlSeconds: 121 }), /within 120 seconds/],
    ['expiring before it was made', async (w: ConsentWorld, id: string) => w.passJws(id, { ttlSeconds: 0 }), /within 120 seconds/],
    ['of another kind', async (w: ConsentWorld, id: string) => signRequest({ consentRequestId: id, serviceUserId: 'user-1', exp: Math.floor(w.now() / 1000) + 60 }, SERVICE.signer, CONSENT_REQUEST_TYP, `${API}/consent/${id}`, w.now()), /typ must be/],
    ['for another page', async (w: ConsentWorld, id: string) => signRequest({ consentRequestId: id, serviceUserId: 'user-1', exp: Math.floor(w.now() / 1000) + 60 }, SERVICE.signer, 'helix-consent-pass+jwt', `${API}/consent/other`, w.now()), /aud must be/],
    ['that is not a JWS', async () => 'not-a-pass', /compact JWS/],
  ])('refuses a pass %s, and opens no session', async (_label, make, message) => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');

    const error = await refusal(world.consent.openPage(created.id, { pass: await make(world, created.id) }));
    expect(error.code).toBe(ErrorCode.CONSENT_PASS_INVALID);
    expect(error.httpStatus).toBe(403);
    expect(error.message).toMatch(message);
    expect((await world.repo.findRequest(created.id))?.pageTokenHash).toBeNull();
  });

  it('refuses a pass that has expired, and one used before', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    const pass = await world.passJws(created.id, { ttlSeconds: 30 });

    expect(await world.consent.openPage(created.id, { pass })).toMatchObject({ kind: 'page' });
    expect((await refusal(world.consent.openPage(created.id, { pass }))).message).toMatch(/already used/);
    const late = await world.passJws(created.id, { ttlSeconds: 30 });
    world.advance(31);
    expect((await refusal(world.consent.openPage(created.id, { pass: late }))).message).toMatch(/expired/);
  });

  it('a request that is closed says so, with or without a pass', async () => {
    const world = consentWorld();
    const { created } = await world.consentTo();

    expect((await refusal(world.consent.openPage(created.id, { pass: await world.passJws(created.id) }))).code).toBe(ErrorCode.CONSENT_REQUEST_CLOSED);
    expect((await refusal(world.consent.openPage(created.id))).code).toBe(ErrorCode.CONSENT_REQUEST_CLOSED);
  });
});

describe('issueUserRootHop', () => {
  it('refuses a root hop that would not stand as a chain (already expired)', async () => {
    const world = consentWorld();
    const key = await world.userKeys.keyFor(SERVICE.did, 'ref');
    await expect(
      world.credentials.issueUserRootHop(world.userKeys.signerOf(key), { invoker: AGENT.did, invocationTarget: SERVICE.did, allowedAction: ['a'], validUntil: new Date(Date.now() - 600_000).toISOString() }, 'r'),
    ).rejects.toMatchObject({ code: ErrorCode.DELEGATION_CHAIN_INVALID });
  });
});

describe('Helix never signs without the click (point 3)', () => {
  it('refuses an approval without the page session, with a mismatched or stale token', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    const digest = hashJson((await world.repo.findRequest(created.id))!.grant);
    // Never opened: no session at all.
    expect((await refusal(world.consent.approve(created.id, { cookieToken: 'x', formToken: 'x', grantDigest: digest, duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_PAGE_SESSION_INVALID);
    const page = await world.openPage(created.id);
    expect((await refusal(world.consent.approve(created.id, { cookieToken: undefined, formToken: page.pageToken, grantDigest: digest, duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_PAGE_SESSION_INVALID);
    expect((await refusal(world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: 'other', grantDigest: digest, duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_PAGE_SESSION_INVALID);
    const reopened = await world.openPage(created.id);
    expect((await refusal(world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: digest, duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_PAGE_SESSION_INVALID);
    await world.consent.approve(created.id, { cookieToken: reopened.pageToken, formToken: reopened.pageToken, grantDigest: digest, duration: 'window' }, 'r');
    expect(world.audit.ofType('consent.approved')).toHaveLength(1);
    // A second click on the same request signs nothing more.
    expect((await refusal(world.consent.approve(created.id, { cookieToken: reopened.pageToken, formToken: reopened.pageToken, grantDigest: digest, duration: 'window' }, 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_CLOSED);
  });

  it('refuses a grant altered between the screen and the click', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    const page = await world.openPage(created.id);
    const shown = page.request.grantDigest;
    const wider = hashJson({ ...page.request.grant, allowedAction: ['orders:read', 'orders:write'] });
    const click = { cookieToken: page.pageToken, formToken: page.pageToken, duration: 'window' };
    expect((await refusal(world.consent.approve(created.id, { ...click, grantDigest: wider }, 'r'))).code).toBe(ErrorCode.CONSENT_GRANT_ALTERED);
    // The stored grant changed under the page (anyone writing the row): its digest no longer matches.
    const repo = world.repo as unknown as { driver: { requests: Map<string, { grant: { allowedAction: string[] } }> } };
    repo.driver.requests.get(created.id)!.grant.allowedAction.push('orders:write');
    expect((await refusal(world.consent.approve(created.id, { ...click, grantDigest: shown }, 'r'))).code).toBe(ErrorCode.CONSENT_GRANT_ALTERED);
    expect(world.audit.ofType('delegation.issued')).toHaveLength(0);
  });

  it('declines without signing', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({ returnUrl: 'https://shop.example/back' }), 'r');
    const page = await world.openPage(created.id);
    expect(await world.consent.deny(created.id, { cookieToken: page.pageToken, formToken: page.pageToken }, 'r')).toEqual({ returnUrl: 'https://shop.example/back' });
    expect((await world.consent.result(created.id)).status).toBe('denied');
    // The decline says whose request it was, at which service, and for what.
    expect(world.audit.ofType('consent.denied')).toEqual([
      expect.objectContaining({ outcome: 'denied', actor: { kind: 'public_did', did: AGENT.did }, resource: { kind: 'public_did', did: SERVICE.did }, authorization: { source: 'delegation', decision: 'denied', scopeId: 'orders:read' }, details: { family: 'consent', phase: 'denied', consentRef: created.id } }),
    ]);
    expect(await world.repo.listLiveUserKeys()).toHaveLength(0);
    expect((await refusal(world.consent.deny(created.id, { cookieToken: page.pageToken, formToken: page.pageToken }, 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_CLOSED);
  });

  it('puts the request back when signing fails, so the user can try again', async () => {
    const world = consentWorld();
    const created = await world.consent.createRequest(await world.requestJws({}), 'r');
    const page = await world.openPage(created.id);
    const issue = world.credentials.issueUserRootHop.bind(world.credentials);
    world.credentials.issueUserRootHop = async () => {
      throw new Error('store down');
    };
    await expect(world.consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration: 'window' }, 'r')).rejects.toThrow('store down');
    expect((await world.repo.findRequest(created.id))!.status).toBe('pending');
    world.credentials.issueUserRootHop = issue;
    const reopened = await world.openPage(created.id);
    await world.consent.approve(created.id, { cookieToken: reopened.pageToken, formToken: reopened.pageToken, grantDigest: reopened.request.grantDigest, duration: 'window' }, 'r');
  });

  it('starts a new cycle when the job shredded the key between lookup and signing', async () => {
    const world = consentWorld();
    const first = await world.consentTo();
    const key = (await world.repo.findUserKey(first.approved.hop.issuer))!;
    const keyFor = world.userKeys.keyFor.bind(world.userKeys);
    let calls = 0;
    world.userKeys.keyFor = async (service, user) => {
      calls += 1;
      if (calls === 1) {
        await world.keyStore.shred({ did: key.did, kid: key.kid });
        await world.repo.markUserKeyShredded(key.did, new Date());
        return key;
      }
      return keyFor(service, user);
    };
    const again = await world.consentTo();
    expect(again.approved.hop.issuer).not.toBe(key.did);
    expect(calls).toBe(2);
  });
});

describe('the service submits an unsigned grant for itself (points 2, 3)', () => {
  it('refuses a grant the service already signed: it holds no key able to sign as a user', async () => {
    const world = consentWorld();
    for (const signedMember of [{ issuer: SERVICE.did }, { proof: { type: 'DataIntegrityProof' } }, { id: 'urn:zcap:1' }, { credentialStatus: {} }]) {
      const error = await refusal(world.consent.createRequest(await world.requestJws({ grant: { ...world.grant(), ...signedMember } }), 'r'));
      expect(error.code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
      expect(error.message).toMatch(/unsigned/);
    }
  });

  it('refuses a request for another service, from an unknown service, or for unattested scopes', async () => {
    const world = consentWorld({ agentScopes: { [AGENT.did]: ['orders:read'] } });
    expect((await refusal(world.consent.createRequest(await world.requestJws({ grant: world.grant({ service: OTHER_SERVICE.did }) }), 'r'))).httpStatus).toBe(403);
    const unknown = await refusal(world.consent.createRequest(await world.requestJws({ grant: world.grant({ service: STRANGER_SERVICE.did }) }, STRANGER_SERVICE.signer), 'r'));
    expect(unknown.code).toBe(ErrorCode.CONSENT_SERVICE_UNKNOWN);
    const wider = await refusal(world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:read', 'orders:write'] }) }), 'r'));
    expect(wider.code).toBe(ErrorCode.CONSENT_GRANT_SCOPE_NOT_ALLOWED);
    // An agent this deployment does not know: the verifier intersects later.
    await world.consent.createRequest(await world.requestJws({ grant: world.grant({ agent: OTHER_AGENT.did, scopes: ['anything'] }) }), 'r');
  });

  it('applies the deployment\'s own rule on who may ask for which agent', async () => {
    const seen: Array<{ serviceDid: string; agentDid: string }> = [];
    const world = consentWorld({
      consent: {
        authorizeRequest: ({ serviceDid, agentDid }) => {
          seen.push({ serviceDid, agentDid });
          if (agentDid === OTHER_AGENT.did) throw new HelixError(ErrorCode.DID_NOT_FOUND, 'Delegatee is not a known agent', 404);
        },
      },
    });
    await world.consent.createRequest(await world.requestJws({}), 'r');
    expect(seen).toEqual([{ serviceDid: SERVICE.did, agentDid: AGENT.did }]);
    const refused = await refusal(world.consent.createRequest(await world.requestJws({ grant: world.grant({ agent: OTHER_AGENT.did }) }), 'r'));
    expect(refused.httpStatus).toBe(404);
  });

  it('checks the signed request: typ, audience, time, jti, signature', async () => {
    const world = consentWorld();
    const body = { serviceUserId: 'user-1', grant: world.grant() };
    const wrongTyp = await signRequest(body, SERVICE.signer, 'kya-os-revocation+jwt', `${API}/v1/consent/requests`, world.now());
    expect((await refusal(world.consent.createRequest(wrongTyp, 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    const wrongAud = await signRequest(body, SERVICE.signer, CONSENT_REQUEST_TYP, `${API}/v1/consent/grants`, world.now());
    expect((await refusal(world.consent.createRequest(wrongAud, 'r'))).message).toMatch(/aud/);
    const old = await signRequest(body, SERVICE.signer, CONSENT_REQUEST_TYP, `${API}/v1/consent/requests`, world.now() - 600_000);
    expect((await refusal(world.consent.createRequest(old, 'r'))).message).toMatch(/iat/);
    const good = await world.requestJws({});
    await world.consent.createRequest(good, 'r');
    expect((await refusal(world.consent.createRequest(good, 'r'))).message).toMatch(/jti/);
    // Signed by another key than the DID it names.
    const forged = await signRequest(body, { ...OTHER_SERVICE.signer, did: SERVICE.did, kid: 'key-1', sign: (data: Uint8Array) => OTHER_SERVICE.signer.sign(data) }, CONSENT_REQUEST_TYP, `${API}/v1/consent/requests`, world.now());
    expect((await refusal(world.consent.createRequest(forged, 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_SIGNATURE_INVALID);
    for (const bad of [42, 'a.b', 'not-base64.e30.x', `${Buffer.from('{"alg":"EdDSA"}').toString('base64url')}.bm90IGpzb24.x`, `${Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: CONSENT_REQUEST_TYP })).toString('base64url')}.${Buffer.from('[]').toString('base64url')}.x`]) {
      expect((await refusal(world.consent.createRequest(bad, 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    }
    // The right typ, but a payload that is not JSON.
    const notJson = `${Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: CONSENT_REQUEST_TYP, kid: `${SERVICE.did}#key-1` })).toString('base64url')}.bm90IGpzb24.${Buffer.alloc(64).toString('base64url')}`;
    expect((await refusal(world.consent.createRequest(notJson, 'r'))).message).toMatch(/payload is not JSON/);
  });

  it('validates the rest of the request', async () => {
    const world = consentWorld({ consent: { maxWindowSeconds: 3600 } });
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ serviceUserId: '' }, /serviceUserId/],
      [{ display: 'x' }, /display/],
      [{ display: { serviceName: '' } }, /serviceName/],
      [{ display: { logoUrl: 'http://shop.example/x.png' } }, /logoUrl/],
      [{ returnUrl: 'javascript:alert(1)' }, /returnUrl/],
      [{ returnUrl: 'not a url' }, /returnUrl/],
      [{ returnUrl: 7 }, /returnUrl/],
      [{ grant: world.grant({ windowSeconds: 7200 }) }, /at most 3600/],
    ];
    const short = world.grant({ windowSeconds: 600 });
    for (const [body, message] of cases) {
      expect((await refusal(world.consent.createRequest(await world.requestJws({ grant: short, ...body }), 'r'))).message).toMatch(message);
    }
    const created = await world.consent.createRequest(await world.requestJws({ grant: short, display: {}, returnUrl: null }), 'r');
    expect((await world.repo.findRequest(created.id))!.display).toEqual({ serviceName: 'Shop' });
  });

  it('reads only the unsigned root grant shape', () => {
    const now = Date.now();
    const base = { validUntil: new Date(now + 1000).toISOString(), credentialSubject: { invoker: AGENT.did, invocationTarget: SERVICE.did, parentCapability: SERVICE.did, allowedAction: ['a'] } };
    const subject = base.credentialSubject;
    expect(readUnsignedGrant({ ...base, '@context': ['x'], type: ['y'], credentialSubject: { ...subject, caveats: [{ type: 'Expiry' }] } }, now, 10)).toEqual({
      invoker: AGENT.did,
      invocationTarget: SERVICE.did,
      parentCapability: SERVICE.did,
      allowedAction: ['a'],
      caveats: [{ type: 'Expiry' }],
      validUntil: base.validUntil,
    });
    const bad: Array<[unknown, RegExp]> = [
      [null, /unsigned root/],
      [{ ...base, extra: 1 }, /unknown members/],
      [{ ...base, credentialSubject: 'x' }, /credentialSubject/],
      [{ ...base, credentialSubject: { ...subject, id: 'urn:zcap:x' } }, /credentialSubject.id/],
      [{ ...base, credentialSubject: { ...subject, controller: 'did:x:y' } }, /unknown members/],
      [{ ...base, credentialSubject: { ...subject, invoker: 'agent' } }, /invoker/],
      [{ ...base, credentialSubject: { ...subject, invocationTarget: 'svc' } }, /invocationTarget/],
      [{ ...base, credentialSubject: { ...subject, parentCapability: 'urn:zcap:parent' } }, /parentCapability/],
      [{ ...base, credentialSubject: { ...subject, invoker: SERVICE.did } }, /itself/],
      [{ ...base, credentialSubject: { ...subject, allowedAction: [] } }, /allowedAction/],
      [{ ...base, credentialSubject: { ...subject, allowedAction: ['a', 'a'] } }, /allowedAction/],
      [{ ...base, credentialSubject: { ...subject, allowedAction: [''] } }, /allowedAction/],
      [{ ...base, credentialSubject: { ...subject, caveats: [{}] } }, /caveats/],
      [{ ...base, credentialSubject: { ...subject, caveats: {} } }, /caveats/],
      [{ ...base, validUntil: 'soon' }, /date-time/],
      [{ ...base, validUntil: new Date(now - 1).toISOString() }, /past/],
    ];
    for (const [value, message] of bad) expect(() => readUnsignedGrant(value, now, 10)).toThrow(message);
  });
});

describe('the agent reads its grants back (nothing to keep in a file)', () => {
  it('returns the live grants this user gave the signing agent at the service, newest first', async () => {
    const world = consentWorld();
    const lookup = (body: Record<string, unknown> = { serviceDid: SERVICE.did, serviceUserId: 'user-1' }, signer = AGENT.signer) => world.lookupJws(body, signer).then((jws) => world.consent.findGrants(jws));
    expect(await lookup()).toEqual({ grants: [] });
    const first = await world.consentTo({}, SERVICE.signer, '1h');
    world.advance(1);
    const second = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:write'] }) }, SERVICE.signer, 'once');
    await world.consentTo({ serviceUserId: 'user-2' });
    await world.consentTo({ grant: world.grant({ agent: OTHER_AGENT.did }) });
    await world.consentTo({ grant: world.grant({ service: OTHER_SERVICE.did }) }, OTHER_SERVICE.signer);
    expect((await lookup()).grants).toEqual([second.approved.hop, first.approved.hop]);
    // Another agent reads only its own; an agent with no grant from this user reads none.
    expect((await lookup(undefined, OTHER_AGENT.signer)).grants.map((grant) => grant.credentialSubject.invoker)).toEqual([OTHER_AGENT.did]);
    expect(await lookup({ serviceDid: SERVICE.did, serviceUserId: 'user-3' })).toEqual({ grants: [] });
    // A grant that ended, or that the user withdrew, is not returned.
    world.advance(301);
    expect((await lookup()).grants).toEqual([first.approved.hop]);
    await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: first.approved.consentId }), 'r');
    expect(await lookup()).toEqual({ grants: [] });
  });

  it('by the consent request a service just made: the grants that already cover what it asks', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:write'] }) });
    const lookup = (requestId: unknown, signer = AGENT.signer) => world.lookupJws({ requestId }, signer).then((jws) => world.consent.findGrants(jws));
    const covered = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:read'] }) }), 'r');
    expect((await lookup(covered.id)).grants).toEqual([approved.hop]);
    const wider = await world.consent.createRequest(await world.requestJws({ grant: world.grant({ scopes: ['orders:read', 'payments:write'] }) }), 'r');
    expect(await lookup(wider.id)).toEqual({ grants: [] });
    const otherUser = await world.consent.createRequest(await world.requestJws({ serviceUserId: 'user-2' }), 'r');
    expect(await lookup(otherUser.id)).toEqual({ grants: [] });
    expect((await refusal(lookup(covered.id, OTHER_AGENT.signer))).httpStatus).toBe(403);
    expect((await refusal(lookup('nope'))).code).toBe(ErrorCode.CONSENT_REQUEST_NOT_FOUND);
    expect((await refusal(lookup(''))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    expect((await refusal(lookup(7))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
  });

  it('naming no user, an agent reads every live grant given to it, at one service when it names one', async () => {
    const world = consentWorld();
    const find = async (body: Record<string, unknown>, signer = AGENT.signer) => (await world.consent.findGrants(await world.lookupJws(body, signer))).grants.map((grant) => grant.id);
    const atShop = await world.consentTo();
    world.advance(1);
    const atAir = await world.consentTo({ grant: world.grant({ service: OTHER_SERVICE.did }) }, OTHER_SERVICE.signer);
    world.advance(1);
    const fromBob = await world.consentTo({ serviceUserId: 'user-2' });
    await world.consentTo({ grant: world.grant({ agent: OTHER_AGENT.did }) });
    // A first link somebody other than a user signed (another agent's hand-off) is not a consent, and is not listed.
    await handOff(world, OTHER_AGENT, AGENT.did);
    expect(await find({})).toEqual([fromBob.approved.hop.id, atAir.approved.hop.id, atShop.approved.hop.id]);
    expect(await find({ serviceDid: OTHER_SERVICE.did })).toEqual([atAir.approved.hop.id]);
    expect(await find({}, OTHER_AGENT.signer)).toHaveLength(1);
    await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: atShop.approved.consentId }), 'r');
    expect(await find({})).toEqual([fromBob.approved.hop.id, atAir.approved.hop.id]);
  });

  it('a service reads the grants one of its users gave at it, and nothing of another service', async () => {
    const world = consentWorld();
    const find = (body: Record<string, unknown>, signer = SERVICE.signer) => world.lookupJws(body, signer).then((jws) => world.consent.findGrants(jws));
    const mine = await world.consentTo();
    world.advance(1);
    const other = await world.consentTo({ grant: world.grant({ agent: OTHER_AGENT.did }) });
    await world.consentTo({ serviceUserId: 'user-2' });
    await world.consentTo({ grant: world.grant({ service: OTHER_SERVICE.did }) }, OTHER_SERVICE.signer);
    expect((await find({ serviceUserId: 'user-1' })).grants).toEqual([other.approved.hop, mine.approved.hop]);
    expect((await find({ serviceUserId: 'user-1', agentDid: AGENT.did })).grants).toEqual([mine.approved.hop]);
    expect((await find({ serviceUserId: 'user-1', serviceDid: SERVICE.did })).grants).toHaveLength(2);
    expect(await find({ serviceUserId: 'nobody' })).toEqual({ grants: [] });
    // It must name its user, may not name another service, and has no consent request to read by.
    expect((await refusal(find({}))).message).toMatch(/serviceUserId/);
    expect((await refusal(find({ serviceUserId: 'user-1', serviceDid: OTHER_SERVICE.did }))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    expect((await refusal(find({ serviceUserId: 'user-1', requestId: 'x' }))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    expect((await refusal(find({ serviceUserId: 'user-1', agentDid: 'planner' }))).message).toMatch(/agentDid/);
    // The other service sees its own user's grant only, though the user id is the same string.
    expect((await find({ serviceUserId: 'user-1' }, OTHER_SERVICE.signer)).grants).toHaveLength(1);
  });

  it('checks the lookup: signed for this route, with a service DID and the service\'s id for the user where it names them', async () => {
    const world = consentWorld();
    const find = (jws: Promise<string>) => jws.then((signed) => world.consent.findGrants(signed));
    expect((await refusal(find(world.lookupJws({ serviceUserId: 'user-1' })))).message).toMatch(/serviceDid/);
    expect((await refusal(find(world.lookupJws({ serviceDid: 'shop', serviceUserId: 'user-1' })))).message).toMatch(/serviceDid/);
    expect((await refusal(find(world.lookupJws({ serviceDid: SERVICE.did, serviceUserId: '' })))).message).toMatch(/serviceUserId/);
    expect((await refusal(find(world.lookupJws({ serviceDid: SERVICE.did, serviceUserId: 7 })))).message).toMatch(/serviceUserId/);
    expect((await refusal(find(world.requestJws({})))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    expect((await refusal(find(world.withdrawalJws({ serviceDid: SERVICE.did, serviceUserId: 'user-1' }, AGENT.signer)))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
  });
});

describe('withdrawal', () => {
  it('revokes the grant with a revocation signed under the user key, and says why in the audit trail', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo();
    const sibling = await world.consentTo({ grant: world.grant({ scopes: ['orders:write'] }) });
    const withdrawn = await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }), 'req-withdraw');
    expect(withdrawn).toEqual({ consentId: approved.hop.id, userDid: approved.hop.issuer, revoked: [approved.hop.id] });
    expect(await world.bitOf(approved.hop)).toEqual({ issuer: approved.hop.issuer, bit: true });
    // Another grant the same user gave the same agent is its own consent: it stays.
    expect(await world.bitOf(sibling.approved.hop)).toEqual({ issuer: approved.hop.issuer, bit: false });
    // Recorded as the grant's revocation: why, by whose key, for which agent, at which service, and what it allowed.
    const [event] = world.audit.ofType('delegation.revoked');
    expect(event).toMatchObject({
      correlationId: 'req-withdraw',
      actor: { did: approved.hop.issuer },
      resource: { did: AGENT.did },
      responsibleParty: { did: SERVICE.did },
      reason: { code: 'consent_withdrawn' },
      authorization: { source: 'delegation', decision: 'denied', delegationRef: approved.hop.id, scopeId: 'orders:read' },
      details: { delegationRef: approved.hop.id },
    });
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }), 'r'))).code).toBe(ErrorCode.CONSENT_WITHDRAWN);
  });

  it('the agent a grant was given to withdraws it on the user\'s word, under the user\'s key', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo();
    const kept = await world.consentTo({ grant: world.grant({ agent: OTHER_AGENT.did }) });
    // Another agent cannot withdraw what was given to this one.
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }, OTHER_AGENT.signer), 'r'))).httpStatus).toBe(403);
    const withdrawn = await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }, AGENT.signer), 'r');
    expect(withdrawn).toEqual({ consentId: approved.hop.id, userDid: approved.hop.issuer, revoked: [approved.hop.id] });
    expect(await world.bitOf(approved.hop)).toEqual({ issuer: approved.hop.issuer, bit: true });
    expect(world.audit.ofType('delegation.revoked').at(-1)!.actor).toEqual({ kind: 'public_did', did: approved.hop.issuer });
    expect(await world.bitOf(kept.approved.hop)).toMatchObject({ bit: false });
    expect(await world.consent.agentOfConsent(kept.approved.consentId)).toBe(OTHER_AGENT.did);
    expect((await refusal(world.consent.agentOfConsent('urn:zcap:none'))).code).toBe(ErrorCode.CONSENT_NOT_FOUND);
  });

  it('nobody else may withdraw it, and only a grant a user signed', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo();
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }, OTHER_SERVICE.signer), 'r'))).httpStatus).toBe(403);
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }, OTHER_AGENT.signer), 'r'))).httpStatus).toBe(403);
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: 'urn:zcap:none' }), 'r'))).code).toBe(ErrorCode.CONSENT_NOT_FOUND);
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({}), 'r'))).code).toBe(ErrorCode.CONSENT_REQUEST_INVALID);
    // A first link somebody else signed (an agent's hand-off) is not a consent.
    const owned = await handOff(world, OTHER_AGENT, AGENT.did);
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: owned.id }), 'r'))).code).toBe(ErrorCode.CONSENT_NOT_FOUND);
    expect(await world.bitOf(approved.hop)).toMatchObject({ bit: false });
  });

  it('the host withdraws a consent by its id (no service request)', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo();
    expect(await world.consent.withdrawConsentById(approved.consentId, 'r')).toEqual({ consentId: approved.hop.id, userDid: approved.hop.issuer, revoked: [approved.hop.id] });
    expect(await world.bitOf(approved.hop)).toEqual({ issuer: approved.hop.issuer, bit: true });
    expect(await world.consent.withdrawConsentById(approved.consentId, 'r')).toBeNull();
    expect((await refusal(world.consent.withdrawConsentById('nope', 'r'))).code).toBe(ErrorCode.CONSENT_NOT_FOUND);
  });

  it('cannot revoke once the key is gone, and passes on any other failure to revoke', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo();
    const revoke = world.revocations.revoke.bind(world.revocations);
    world.revocations.revoke = async () => {
      throw new Error('status list down');
    };
    await expect(world.consent.withdrawConsentById(approved.consentId, 'r')).rejects.toThrow('status list down');
    world.revocations.revoke = revoke;
    await world.repo.markUserKeyShredded(approved.hop.issuer, new Date());
    expect((await refusal(world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }), 'r'))).code).toBe(ErrorCode.USER_KEY_NOT_SIGNABLE);
  });
});

describe('audit', () => {
  it('never fails a consent because its event could not be recorded, rejected or thrown', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const rejecting = consentWorld({ consent: { audit: { record: async () => Promise.reject(new Error('sink down')) } as never } });
      expect((await rejecting.consentTo()).approved.hop.id).toMatch(/^urn:/);
      const throwing = consentWorld({ consent: { audit: { record: () => { throw 'not an error'; } } as never } });
      expect((await throwing.consentTo()).approved.hop.id).toMatch(/^urn:/);
      await vi.waitFor(() => expect(errors).toHaveBeenCalledWith('AUDIT_RECORD_FAILED', 'sink down'));
      expect(errors).toHaveBeenCalledWith('AUDIT_RECORD_FAILED', 'not an error');
    } finally {
      errors.mockRestore();
    }
  });
});
