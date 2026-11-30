// Copyright 2026 DgVerse LLP
// KYA-OS story C-E point 4 and 5: CredentialService reissues, expires and revokes the hops bound to a key.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  EnvSigner,
  buildDelegationHop,
  derivePublicKey,
  evaluateDelegationChain,
  publicKeyToMultibase,
  rootHopInput,
  verifyDelegationChainProofs,
  type BitstringStatusEntry,
  type BuildDelegationHopInput,
  type DIDDocument,
  type SignedDelegationHop,
} from '../../../src/core/index.js';
import { VcRepository } from '../../../src/repositories/vc.repository.js';
import { DidKeyRepository } from '../../../src/repositories/did-key.repository.js';
import { AesGcmKeyCustody } from '../../../src/services/key-custody/key-custody.js';
import { CredentialService, type CredentialStatusStore } from '../../../src/services/credentials/credential.service.js';
import { TestAuditTrail } from '../../utils/TestAuditTrail.js';
import type { DidResolver } from '../../../src/core/credentials/index.js';
import { testDidDocument } from '../../utils/didDocuments.js';

const HELIX_KEY = '1'.repeat(64);
const helixDid = `did:key:${publicKeyToMultibase(derivePublicKey(HELIX_KEY))}`;
const helixSigner = new EnvSigner({ did: helixDid, envVar: 'K', env: { K: HELIX_KEY } });
const RESOURCE = 'did:web:service.example:orders';
const LIST_URL = 'http://localhost:3000/v1/status-list/helix-status-list-1';

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 5));

describe('CredentialService as the hop reissuer (story C-E)', () => {
  let vcRepo: VcRepository;
  let keyRepo: DidKeyRepository;
  let custody: AesGcmKeyCustody;
  let audit: TestAuditTrail;
  let service: CredentialService;
  let agentDid: string;
  let delegateDid: string;
  /** The agent that starts the chains with a hand-off of its own; its key is one Helix holds, so Helix can reissue its links. */
  let starterDid: string;
  let claimEntry: () => Promise<{ statusListCredentialUrl: string; statusListIndex: number }>;
  const documents: Record<string, DIDDocument> = {};
  const resolve = (async (did: string) => documents[did]) as unknown as DidResolver;

  async function custodialAgent(): Promise<string> {
    const { publicKey, encrypted } = custody.generateAndEncrypt();
    const did = `did:key:${publicKeyToMultibase(publicKey)}`;
    await keyRepo.create({ did, subjectType: 'agent', ...encrypted });
    documents[did] = testDidDocument(did, publicKey);
    return did;
  }

  beforeEach(async () => {
    vcRepo = new VcRepository();
    await vcRepo.createStatusList('helix-status-list-1', 'list');
    keyRepo = new DidKeyRepository();
    custody = new AesGcmKeyCustody('22'.repeat(32));
    let index = 0;
    const statusStore = {
      claimStatusListEntry: vi.fn(async () => ({ statusListCredentialUrl: LIST_URL, statusListIndex: (index += 1) })),
      revokeVC: vi.fn(async (vcId: string) => {
        await vcRepo.revokeVc(vcId, 'helix-status-list-1', 'list');
        return { vcId, revoked: true as const, revokedAt: new Date().toISOString() };
      }),
      ownsEntry: vi.fn(async () => true),
    };
    claimEntry = statusStore.claimStatusListEntry;
    audit = new TestAuditTrail();
    service = new CredentialService(
      vcRepo,
      statusStore as unknown as CredentialStatusStore,
      { resolveDID: vi.fn(async () => ({})), registerResolvedDID: vi.fn(async () => undefined) } as unknown as ConstructorParameters<typeof CredentialService>[2],
      helixSigner,
      keyRepo,
      custody,
      audit as unknown as ConstructorParameters<typeof CredentialService>[6],
    );
    documents[helixDid] = testDidDocument(helixDid, derivePublicKey(HELIX_KEY));
    agentDid = await custodialAgent();
    delegateDid = await custodialAgent();
    starterDid = await custodialAgent();
  });

  /** A fresh entry on the status list, as a link carries it. */
  async function freshEntry(): Promise<BitstringStatusEntry> {
    const entry = await claimEntry();
    return { id: `${entry.statusListCredentialUrl}#${entry.statusListIndex}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(entry.statusListIndex), statusListCredential: entry.statusListCredentialUrl };
  }

  /**
   * A first link `from` signed itself, unregistered: a hand-off to `to` on an entry of `from`'s own list.
   * `named: false` leaves out who it acts for, as links stored before that field existed do.
   */
  async function signFirstLink(from: string, to: string, overrides: Partial<BuildDelegationHopInput> = {}, named = true): Promise<SignedDelegationHop> {
    return buildDelegationHop(
      rootHopInput({
        invoker: to,
        invocationTarget: RESOURCE,
        allowedAction: ['orders:read'],
        validUntil: '2031-01-01T00:00:00Z',
        statusEntry: await freshEntry(),
        ...(named ? { onBehalfOf: from, issuerType: 'agent' as const } : {}),
        ...overrides,
      }),
      await service.signerFor(from),
    );
  }

  /** The starter's hand-off to `to`, kept by Helix as the first link of a chain (`registerLink`). */
  async function handOff(to: string, overrides: Partial<BuildDelegationHopInput> = {}): Promise<SignedDelegationHop> {
    const link = await signFirstLink(starterDid, to, overrides);
    await service.registerLink(link, starterDid, resolve, 'r');
    return link;
  }

  /** The agent's hops before its rotation: a leaf first link, and a first link it re-delegated below. */
  async function hopsBeforeRotation() {
    const leaf = await handOff(agentDid, { caveats: [{ type: 'ValidUntil', date: '2030-01-01T00:00:00Z' }] });
    const parent = await handOff(agentDid, { allowedAction: ['orders:read', 'orders:write'] });
    const { hop: child } = await service.issueHop(parent.id, { invoker: delegateDid, allowedAction: ['orders:read'] }, 'r3');
    await tick();
    const rotatedAt = new Date();
    await tick();
    return { leaf, parent, child, bound: { from: new Date(0), until: rotatedAt } };
  }

  it('reissues each leaf hop of the agent from its issuer: same grant, new id and status entry, a chain that verifies', async () => {
    const { leaf, parent, bound } = await hopsBeforeRotation();
    const result = await service.reissueHopsForKid({ did: agentDid, oldKid: `${agentDid}#key-1`, newKid: `${agentDid}#key-2`, requestId: 'rot', bound });
    expect(result).toMatchObject({ reissued: 1, pending: false, pendingIssuers: [] });
    // The hop the agent re-delegated under stays as it is: its child was signed by the agent's key while it was current.
    expect(Object.keys(result.reissuedHops!)).toEqual([leaf.id]);
    const fresh = (await vcRepo.findByVcId(result.reissuedHops![leaf.id]!))!;
    const hop = fresh.vcJson as SignedDelegationHop;
    expect(hop.id).not.toBe(leaf.id);
    expect(hop.credentialStatus.statusListIndex).not.toBe(leaf.credentialStatus.statusListIndex);
    expect(hop.issuer).toBe(starterDid);
    expect(hop.credentialSubject).toMatchObject({ invoker: agentDid, parentCapability: RESOURCE, invocationTarget: RESOURCE, allowedAction: ['orders:read'], caveats: leaf.credentialSubject.caveats, onBehalfOf: starterDid, issuerType: 'agent' });
    expect(hop.validUntil).toBe(leaf.validUntil);
    expect(evaluateDelegationChain([hop]).ok).toBe(true);
    expect((await verifyDelegationChainProofs([hop], resolve)).ok).toBe(true);
    expect((await vcRepo.findByVcId(parent.id))!.revokedAt).toBeNull();
    await audit.flush();
    expect(audit.ofType('delegation.issued').at(-1)).toMatchObject({ correlationId: 'rot', action: { name: 'reissued' }, details: { delegationRef: hop.id } });
  });

  it('a link under another names who the chain acts on behalf of, and a reissue keeps it', async () => {
    const { child, bound } = await hopsBeforeRotation();
    // The chain starts with the starter's hand-off, so it acts on behalf of the starter.
    expect(child.credentialSubject).toMatchObject({ onBehalfOf: starterDid, issuerType: 'agent' });
    const result = await service.reissueHopsForKid({ did: delegateDid, oldKid: `${delegateDid}#key-1`, newKid: `${delegateDid}#key-2`, requestId: 'rot', bound });
    const fresh = (await vcRepo.findByVcId(result.reissuedHops![child.id]!))!.vcJson as SignedDelegationHop;
    expect(fresh.id).not.toBe(child.id);
    expect(fresh.credentialSubject).toMatchObject({ invoker: delegateDid, onBehalfOf: starterDid, issuerType: 'agent' });
  });

  it('an older first link that names no one: the links below act on behalf of its issuer, and a reissue adds nothing', async () => {
    // Stored before links said who they act for: kept as it is, not through registerLink, which wants a hand-off.
    const older = await signFirstLink(starterDid, agentDid, {}, false);
    await vcRepo.createVc({ vcId: older.id, subjectDid: agentDid, subjectType: 'agent', vcJson: older, statusListIndex: Number(older.credentialStatus.statusListIndex), expiresAt: null, vcType: 'DelegationCredential', issuerDid: starterDid });
    const { hop: child } = await service.issueHop(older.id, { invoker: delegateDid, allowedAction: ['orders:read'] }, 'r');
    expect(child.credentialSubject).toMatchObject({ onBehalfOf: starterDid, issuerType: 'agent' });
    // A link the agent adds under it itself, in its SDK, is kept when it acts on behalf of that same issuer.
    const own = await buildDelegationHop(
      { invoker: delegateDid, parentCapability: older.id, invocationTarget: RESOURCE, allowedAction: ['orders:read'], validUntil: older.validUntil, statusEntry: await freshEntry(), onBehalfOf: starterDid, issuerType: 'agent' },
      await service.signerFor(agentDid),
    );
    expect(await service.registerLink(own, agentDid, resolve, 'r')).toEqual({ id: own.id, stored: true });
    const leaf = await signFirstLink(starterDid, delegateDid, {}, false);
    await vcRepo.createVc({ vcId: leaf.id, subjectDid: delegateDid, subjectType: 'agent', vcJson: leaf, statusListIndex: Number(leaf.credentialStatus.statusListIndex), expiresAt: null, vcType: 'DelegationCredential', issuerDid: starterDid });
    const result = await service.reissueHopsForKid({ did: delegateDid, oldKid: 'a', newKid: 'b', requestId: 'rot' });
    const fresh = (await vcRepo.findByVcId(result.reissuedHops![leaf.id]!))!.vcJson as SignedDelegationHop;
    expect(fresh.credentialSubject.onBehalfOf).toBeUndefined();
    expect(fresh.credentialSubject.issuerType).toBeUndefined();
  });

  it('reports a hop whose issuer holds its own key, for its SDK to reissue', async () => {
    const { leaf, bound } = await hopsBeforeRotation();
    vi.spyOn(service, 'signerFor').mockRejectedValue(new Error('No key held'));
    const result = await service.reissueHopsForKid({ did: agentDid, oldKid: 'a', newKid: 'b', requestId: 'rot', bound });
    expect(result).toMatchObject({ reissued: 0, pendingIssuers: [{ hopId: leaf.id, issuer: starterDid }] });
  });

  it('reads only hops issued while the old key was current, and only hops delegated to the agent', async () => {
    await hopsBeforeRotation();
    const future = { from: new Date(Date.now() + 60_000), until: null };
    expect(await service.reissueHopsForKid({ did: agentDid, oldKid: 'a', newKid: 'b', requestId: 'rot', bound: future })).toMatchObject({ reissued: 0 });
    // The delegate's own hop is its leaf; with no window it is reissued by its issuer, the agent.
    const forDelegate = await service.reissueHopsForKid({ did: delegateDid, oldKid: 'a', newKid: 'b', requestId: 'rot' });
    expect(forDelegate.reissued).toBe(1);
    const reissued = (await vcRepo.findByVcId(Object.values(forDelegate.reissuedHops!)[0]!))!;
    expect((reissued.vcJson as SignedDelegationHop).issuer).toBe(agentDid);
  });

  it('when the overlap ends, the old hops that were reissued expire; the others run to their own validUntil', async () => {
    const { leaf, parent, child, bound } = await hopsBeforeRotation();
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'a', requestId: 'fin', bound })).toEqual([]);
    const result = await service.reissueHopsForKid({ did: agentDid, oldKid: 'a', newKid: 'b', requestId: 'rot', bound });
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'a', requestId: 'fin', bound })).toEqual([leaf.id]);
    expect((await vcRepo.findByVcId(leaf.id))!.revokedAt).not.toBeNull();
    expect((await vcRepo.findByVcId(result.reissuedHops![leaf.id]!))!.revokedAt).toBeNull();
    expect((await vcRepo.findByVcId(parent.id))!.revokedAt).toBeNull();
    expect((await vcRepo.findByVcId(child.id))!.revokedAt).toBeNull();
    // Nothing is due without a window that ended, nor for a DID with no hops.
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'a', requestId: 'fin', bound: { from: new Date(0), until: null } })).toEqual([]);
    expect(await service.expireHopsForKid({ did: 'did:key:z6MkNobody', kid: 'a', requestId: 'fin' })).toEqual([]);
  });

  it('a compromised key: every hop bound to it is revoked, with the hops below it', async () => {
    const { leaf, parent, child, bound } = await hopsBeforeRotation();
    const revoked = await service.revokeHopsForKid({ did: agentDid, kid: 'a', requestId: 'cmp', bound });
    expect(revoked.sort()).toEqual([leaf.id, parent.id, child.id].sort());
    for (const id of [leaf.id, parent.id, child.id]) expect((await vcRepo.findByVcId(id))!.revokedAt).not.toBeNull();
    expect(await service.revokeHopsForKid({ did: agentDid, kid: 'a', requestId: 'cmp', bound })).toEqual([]);
  });

  it('keeps validFrom on a reissued hop; expires nothing when no hop was bound; revokes a hop once when a cascade already took it', async () => {
    const future = new Date(Date.now() + 1000).toISOString();
    const dated = await handOff(agentDid);
    // The stored copy is what the reissuer reads: give it a validFrom as a hop may carry one.
    const record = (await vcRepo.findByVcId(dated.id))!;
    (record.vcJson as Record<string, unknown>)['validFrom'] = future;
    await tick();
    const bound = { from: new Date(0), until: new Date() };
    await tick();
    const result = await service.reissueHopsForKid({ did: agentDid, oldKid: 'a', newKid: 'b', requestId: 'rot', bound });
    expect(((await vcRepo.findByVcId(result.reissuedHops![dated.id]!))!.vcJson as { validFrom?: string }).validFrom).toBe(future);
    expect(await service.expireHopsForKid({ did: delegateDid, kid: 'a', requestId: 'fin', bound })).toEqual([]);
    // The agent re-delegates to itself below its own hop: revoking the parent takes the child, which is then skipped.
    const { hop: self } = await service.issueHop(result.reissuedHops![dated.id]!, { invoker: agentDid, allowedAction: ['orders:read'] }, 'r');
    // A hop with a hop below it does not expire with the overlap, even with a reissued twin.
    const later = { from: bound.until, until: new Date(Date.now() + 60_000) };
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'b', requestId: 'fin', bound: later })).toEqual([]);
    const revoked = await service.revokeHopsForKid({ did: agentDid, kid: 'b', requestId: 'cmp', bound: later });
    expect(revoked.sort()).toEqual([result.reissuedHops![dated.id]!, self.id].sort());
  });

  it('an old hop with a reissued twin but a hop below it runs to its own validUntil', async () => {
    const { leaf, bound } = await hopsBeforeRotation();
    await service.reissueHopsForKid({ did: agentDid, oldKid: 'a', newKid: 'b', requestId: 'rot', bound });
    await service.issueHop(leaf.id, { invoker: delegateDid, allowedAction: ['orders:read'], caveats: leaf.credentialSubject.caveats ?? [] }, 'r');
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'a', requestId: 'fin', bound })).toEqual([]);
  });

  it('a hop with neither a proof time nor a row time is bound to no window, and is still revoked when no window is given', async () => {
    const hop = await handOff(agentDid);
    const timeless = async () => {
      const record = (await vcRepo.findByVcId(hop.id))!;
      const json = { ...(record.vcJson as Record<string, unknown>) };
      delete json['proof'];
      return [{ ...record, vcJson: json, createdAt: undefined }, { ...record, vcJson: json, vcId: hop.id, createdAt: undefined }] as never;
    };
    const spy = vi.spyOn(vcRepo, 'findActiveBySubjectDid').mockImplementation(timeless);
    expect(await service.expireHopsForKid({ did: agentDid, kid: 'a', requestId: 'fin', bound: { from: new Date(0), until: new Date() } })).toEqual([]);
    expect(await service.revokeHopsForKid({ did: agentDid, kid: 'a', requestId: 'cmp' })).toEqual([hop.id]);
    spy.mockRestore();
  });

  it('a hop without a proof time is placed by its row time', async () => {
    const hop = await handOff(agentDid);
    const unsigned: Record<string, unknown> = { ...(hop as unknown as Record<string, unknown>) };
    delete unsigned['proof'];
    await vcRepo.createVc({ vcId: 'urn:zcap:legacy', subjectDid: agentDid, subjectType: 'agent', vcJson: { ...unsigned, id: 'urn:zcap:legacy' }, statusListIndex: 99, expiresAt: null, vcType: 'DelegationCredential', issuerDid: starterDid });
    const revoked = await service.revokeHopsForKid({ did: agentDid, kid: 'a', requestId: 'cmp', bound: { from: new Date(Date.now() - 60_000), until: new Date(Date.now() + 60_000) } });
    expect(revoked.sort()).toEqual([hop.id, 'urn:zcap:legacy'].sort());
  });

  it('reissues the identity credential after a compromise; anything else is not an identity', async () => {
    const identity = await service.issueIdentity({ agentDid, name: 'bot', ownerDid: helixDid }, 'i');
    const renewed = await service.reissueIdentity({ vcId: identity.id }, 'cmp');
    expect(renewed).toMatch(/^urn:uuid:/);
    expect(renewed).not.toBe(identity.id);
    expect(await service.reissueIdentity({ vcId: 'urn:uuid:none' }, 'cmp')).toBeNull();
  });
});
