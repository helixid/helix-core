// Copyright 2026 DgVerse LLP
// The copy Helix keeps of a link an agent signed itself, in its SDK: a hand-off the agent starts, and a
// link it adds under a user's consent. Stored only when it is what Helix would have signed itself.
import { describe, expect, it } from 'vitest';
import { ErrorCode, HelixError, buildDelegationHop, rootHopInput, type BuildDelegationHopInput, type SignedDelegationHop } from '../../../src/core/index.js';
import { AGENT, HELIX, OTHER_AGENT, OTHER_SERVICE, SERVICE, consentWorld, type ConsentWorld } from './consent/harness.js';

async function refusal(promise: Promise<unknown>): Promise<HelixError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(HelixError);
    return error as HelixError;
  }
  throw new Error('expected a refusal');
}

const UNTIL = new Date(Date.now() + 3_600_000).toISOString();

/** A hand-off `from` starts: a first link it signs itself, on an entry of its own list. */
async function handOff(world: ConsentWorld, from: typeof AGENT, to: string, overrides: Partial<BuildDelegationHopInput> = {}): Promise<SignedDelegationHop> {
  const statusEntry = await world.statusLists.statusEntryFor(from.did);
  return buildDelegationHop(
    rootHopInput({ invoker: to, invocationTarget: SERVICE.did, allowedAction: ['orders:read'], validUntil: UNTIL, statusEntry, onBehalfOf: from.did, issuerType: 'agent', ...overrides }),
    from.signer,
  );
}

describe('registerLink: the copy of a link its issuer signed itself', () => {
  it('keeps a hand-off an agent starts, once, and its issuer can then revoke it like any credential', async () => {
    const world = consentWorld();
    const link = await handOff(world, AGENT, OTHER_AGENT.did);
    expect(await world.credentials.registerLink(link, AGENT.did, world.resolve, 'r1')).toEqual({ id: link.id, stored: true });
    expect(await world.vcRepo.findByVcId(link.id)).toMatchObject({ subjectDid: OTHER_AGENT.did, issuerDid: AGENT.did, vcType: 'DelegationCredential', parentVcId: null });
    expect(world.audit.ofType('delegation.issued').at(-1)).toMatchObject({ action: { name: 'registered' }, actor: { did: AGENT.did }, resource: { did: OTHER_AGENT.did }, details: { delegationRef: link.id } });
    // Sent again: nothing changes. Another credential under the same id: refused.
    expect(await world.credentials.registerLink(link, AGENT.did, world.resolve, 'r2')).toEqual({ id: link.id, stored: false });
    const twin = await handOff(world, AGENT, OTHER_AGENT.did, { id: link.id });
    expect((await refusal(world.credentials.registerLink(twin, AGENT.did, world.resolve, 'r'))).httpStatus).toBe(409);
    expect((await world.credentials.grantsGivenTo(OTHER_AGENT.did)).map((grant) => grant.vcId)).toEqual([link.id]);
    expect((await world.credentials.linksIssuedBy(AGENT.did)).map((issued) => issued.vcId)).toEqual([link.id]);
    expect(await world.credentials.linksIssuedBy(OTHER_AGENT.did)).toEqual([]);
    await world.revocations.revoke(link.id, AGENT.signer, 'r3');
    expect((await world.vcRepo.findByVcId(link.id))!.revokedAt).not.toBeNull();
  });

  it('refuses a link that is not what Helix would have signed', async () => {
    const world = consentWorld();
    const store = (link: unknown, signer = AGENT.did) => refusal(world.credentials.registerLink(link, signer, world.resolve, 'r'));
    const good = await handOff(world, AGENT, OTHER_AGENT.did);
    // Not a link, a link changed after signing, a link somebody else sent.
    expect((await store({ not: 'a link' })).message).toMatch(/does not verify: schema_invalid/);
    expect((await store({ ...good, credentialSubject: { ...good.credentialSubject, allowedAction: ['orders:write'] } })).message).toMatch(/does not verify: signature_invalid/);
    expect((await store(good, OTHER_AGENT.did)).httpStatus).toBe(403);
    // An entry on another list, one nobody claimed, or one a stored credential already uses.
    const foreign = await world.statusLists.statusEntryFor(HELIX.did);
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { statusEntry: foreign }))).message).toMatch(/revocation entry/);
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { statusEntry: { ...good.credentialStatus, statusListIndex: '9999' } }))).message).toMatch(/revocation entry/);
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { statusEntry: { ...good.credentialStatus, statusListCredential: 'https://elsewhere.example/list' } }))).message).toMatch(/revocation entry/);
    await world.credentials.registerLink(good, AGENT.did, world.resolve, 'r');
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { statusEntry: good.credentialStatus }))).httpStatus).toBe(409);
    // A first link that does not say it is the agent's own hand-off: a user's grant is signed only at consent.
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { issuerType: 'user' }))).message).toMatch(/hand-off/);
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { onBehalfOf: OTHER_AGENT.did }))).message).toMatch(/hand-off/);
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { onBehalfOf: undefined, issuerType: undefined } as never))).message).toMatch(/hand-off/);
    // One that would not stand as a chain (already ended).
    expect((await store(await handOff(world, AGENT, OTHER_AGENT.did, { validUntil: new Date(Date.now() - 600_000).toISOString() }))).code).toBe(ErrorCode.DELEGATION_CHAIN_INVALID);
  });

  it('keeps a link an agent adds under a user\'s consent, when it was delegated to it and does not widen it', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:write'] }) });
    const under = async (overrides: Partial<BuildDelegationHopInput> = {}, from = AGENT): Promise<SignedDelegationHop> =>
      buildDelegationHop(
        {
          invoker: OTHER_AGENT.did,
          parentCapability: approved.hop.id,
          invocationTarget: SERVICE.did,
          allowedAction: ['orders:read'],
          validUntil: approved.hop.validUntil,
          statusEntry: await world.statusLists.statusEntryFor(from.did),
          onBehalfOf: approved.hop.issuer,
          issuerType: 'agent',
          ...overrides,
        },
        from.signer,
      );
    const child = await under();
    expect(await world.credentials.registerLink(child, AGENT.did, world.resolve, 'r')).toEqual({ id: child.id, stored: true });
    expect(await world.vcRepo.findByVcId(child.id)).toMatchObject({ parentVcId: approved.hop.id, subjectDid: OTHER_AGENT.did });
    expect((await world.credentials.chainOf(child.id)).map((hop) => hop.id)).toEqual([approved.hop.id, child.id]);
    const store = (link: unknown, signer = AGENT.did) => refusal(world.credentials.registerLink(link, signer, world.resolve, 'r'));
    // Wider than the consent, under a parent Helix does not hold, on behalf of someone else, or by an agent the parent was not given to.
    expect((await store(await under({ allowedAction: ['orders:read', 'payments:write'] }))).code).toBe(ErrorCode.DELEGATION_CHAIN_INVALID);
    expect((await store(await under({ parentCapability: 'urn:zcap:nowhere' }))).code).toBe(ErrorCode.DELEGATION_PARENT_VC_NOT_FOUND);
    expect((await store(await under({ onBehalfOf: AGENT.did }))).message).toMatch(/on behalf of whoever issued the first link/);
    expect((await store(await under({ issuerType: 'user' }))).message).toMatch(/on behalf of whoever issued the first link/);
    expect((await store(await under({}, OTHER_AGENT), OTHER_AGENT.did)).httpStatus).toBe(403);
    expect((await store(await under({ invocationTarget: OTHER_SERVICE.did }))).code).toBe(ErrorCode.DELEGATION_CHAIN_INVALID);
    // Withdrawing the consent takes the stored link with it, and nothing new is kept under it.
    const withdrawn = await world.consent.withdrawConsent(await world.withdrawalJws({ consentId: approved.consentId }), 'r');
    expect(withdrawn.revoked.sort()).toEqual([approved.hop.id, child.id].sort());
    expect((await store(await under())).message).toMatch(/is revoked/);
  });

  it('stores nothing when the deployment cannot tell whose entry it is', async () => {
    const world = consentWorld();
    const link = await handOff(world, AGENT, OTHER_AGENT.did);
    const owns = world.statusLists.ownsEntry.bind(world.statusLists);
    (world.statusLists as { ownsEntry?: unknown }).ownsEntry = undefined;
    expect((await refusal(world.credentials.registerLink(link, AGENT.did, world.resolve, 'r'))).message).toMatch(/revocation entry/);
    (world.statusLists as { ownsEntry?: unknown }).ownsEntry = owns;
    await world.credentials.registerLink(link, AGENT.did, world.resolve, 'r');
  });
});
