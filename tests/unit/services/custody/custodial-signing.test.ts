// Copyright 2026 DgVerse LLP
// KYA-OS story F-3: services created through the custody routes sign consent grants through the KeyStore (stories
// rule 8); custodial agents sign KYA-OS delegation hops through the generic /sign route; agents log the enrollment event.
import * as ed25519 from '@noble/ed25519';
import { describe, expect, it, vi } from 'vitest';
import {
  CustodialSigningRefusedError,
  createEd25519Proof,
  base64UrlDecodeStrict,
  base64UrlEncode,
  buildDelegationHop,
  derivePublicKey,
  proofKeyOf,
  rootHopInput,
  verificationMethodOfKey,
  verifyDelegationHop,
  verifyDelegationChainProofs,
  verifyCapabilityAttestation,
  EnvSigner,
  type Signer,
  type DIDDocument,
  type SignedDelegationHop,
} from '../../../../src/core/index.js';
import { DidKeyRepository } from '../../../../src/repositories/did-key.repository.js';
import { VcRepository } from '../../../../src/repositories/vc.repository.js';
import { CredentialService } from '../../../../src/services/credentials/credential.service.js';
import { AesGcmKeyCustody } from '../../../../src/services/key-custody/key-custody.js';
import { TestAuditTrail } from '../../../utils/TestAuditTrail.js';
import { clientKey, enrollmentSignature, CustodyEvents, events, harness, type Harness } from './harness.js';

const MASTER = 'b'.repeat(64);

async function documentOf(h: Harness, did: string): Promise<DIDDocument> {
  return (await h.dids.findDidById(did))!.didDocument as DIDDocument;
}

/** What HelixCustodialSigner does in the SDKs: POST /v1/agents/{did}/sign, here the service method behind it. */
function custodialSigner(h: Harness, did: string): Signer {
  return {
    did,
    kid: 'key-1',
    sign: async (data: Uint8Array) => base64UrlDecodeStrict((await h.service.sign(did, { payload: base64UrlEncode(data) }, h.context({ actor: 'account:acc_1' }), 'agent')).signature)!,
  };
}

describe('createEd25519Proof with a Signer', () => {
  it('makes the same proof as the raw key, and refuses a signer that returns no signature', async () => {
    const seed = '7d'.repeat(32);
    const payload = { a: 1, b: ['x'] };
    const at = new Date('2026-11-22T00:00:00Z');
    const signer = { did: 'did:web:h:o:a', kid: 'key-1', sign: async (data: Uint8Array) => ed25519.sign(data, Buffer.from(seed, 'hex')) };
    expect(await createEd25519Proof(payload, signer, 'did:web:h:o:a#key-1', at)).toEqual(await createEd25519Proof(payload, seed, 'did:web:h:o:a#key-1', at));
    await expect(createEd25519Proof(payload, { ...signer, sign: async () => new Uint8Array(3) }, 'v', at)).rejects.toThrow(/64-byte/);
    expect(verificationMethodOfKey({ did: 'did:web:h:o:a', signer: { ...signer, kid: '#key-2' } })).toBe('did:web:h:o:a#key-2');
    expect(verificationMethodOfKey({ did: 'did:web:h:o:a', privateKeyHex: seed })).toBe('did:web:h:o:a#key-1');
    expect(proofKeyOf({ did: 'd', privateKeyHex: seed })).toBe(seed);
    expect(proofKeyOf({ did: 'd', signer })).toBe(signer);
    expect(derivePublicKey(seed)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('KYA-OS delegation for custodial agents: signed through the generic /sign route', () => {
  it('a custodial agent signs a delegation hop with its KeyStore key; the hop verifies against its DID document and the signature is audited', async () => {
    const h = harness();
    const delegator = await h.service.createAgent({ name: 'Delegator', scopes: ['read:orders'], keyCustody: 'helix' }, h.context());
    const delegatee = await h.service.createAgent({ name: 'Delegatee', keyCustody: 'helix' }, h.context());
    const hop = await buildDelegationHop(
      rootHopInput({
        invoker: delegatee.did,
        invocationTarget: 'did:web:orders.example',
        allowedAction: ['read:orders'],
        validUntil: '2027-01-01T00:00:00Z',
        statusEntry: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://helix.example/v1/status-list/1' },
      }),
      custodialSigner(h, delegator.did),
    );
    expect(hop.issuer).toBe(delegator.did);
    const verified = await verifyDelegationHop(hop, async (did) => (await documentOf(h, did)) as never);
    expect(verified).toMatchObject({ ok: true, issuer: delegator.did, invoker: delegatee.did });
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNATURE)).toEqual([expect.objectContaining({ actor: 'account:acc_1', did: delegator.did, kid: `${delegator.did}#key-1` })]);
  });

  it('after a change to self custody, Helix no longer signs for the agent, through /sign or for a grant', async () => {
    const h = harness();
    const agent = await h.service.createAgent({ name: 'Mover', keyCustody: 'helix' }, h.context());
    const key = clientKey();
    const { rotationProof } = await import('./harness.js');
    await h.service.changeCustody(agent.did, { keyCustody: 'self', publicKeyJwk: key.publicKeyJwk, proof: rotationProof(key, agent.did, `${agent.did}#key-2`, h.now.value.toISOString()) }, h.context());
    await expect(custodialSigner(h, agent.did).sign(new Uint8Array([1]))).rejects.toThrow(CustodialSigningRefusedError);
    expect(await h.service.signerFor(agent.did, 'agent', { requestId: 'req', purpose: 'grant' })).toBeUndefined();
    expect(await h.service.isActiveAgent(agent.did)).toBe(true);
  });
});

describe('delegation hops Helix issues for custodial agents and services (F-3 parity)', () => {
  /** A CredentialService over an in-memory store, its custodial keys from the harness's CustodyService. */
  async function credentialsFor(h: Harness, attach = true): Promise<CredentialService> {
    const vcRepo = new VcRepository();
    await vcRepo.createStatusList('helix-status-list-1', 'list');
    let index = 0;
    const statusStore = {
      claimStatusListEntry: async () => ({ statusListCredentialUrl: 'https://helix.example/v1/status-list/helix-status-list-1', statusListIndex: (index += 1) }),
      revokeVC: async () => ({}),
      ownsEntry: async () => true,
    };
    const helix = new EnvSigner({ did: 'did:web:helix.example', envVar: 'K', env: { K: '5c'.repeat(32) } });
    const credentials = new CredentialService(
      vcRepo,
      statusStore as never,
      { resolveDID: async () => ({}), registerResolvedDID: async () => undefined } as never,
      helix,
      new DidKeyRepository(),
      new AesGcmKeyCustody(MASTER),
      new TestAuditTrail(),
    );
    if (attach) credentials.attachCustodialKeys(h.service);
    return credentials;
  }

  let entryIndex = 1000;
  /** A hand-off `from` signs itself, as its SDK does through /sign; not yet sent to Helix. */
  async function signHandOff(h: Harness, from: string, to: string, invocationTarget: string): Promise<SignedDelegationHop> {
    return buildDelegationHop(
      rootHopInput({
        invoker: to,
        invocationTarget,
        allowedAction: ['read:orders'],
        validUntil: new Date(Date.now() + 86_400_000).toISOString(),
        statusEntry: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String((entryIndex += 1)), statusListCredential: 'https://helix.example/v1/status-list/helix-status-list-1' },
        onBehalfOf: from,
        issuerType: 'agent',
      }),
      custodialSigner(h, from),
    );
  }

  /** Sends a signed hand-off to Helix, which keeps it as the first link of a chain (`registerLink`). */
  async function keep(h: Harness, credentials: CredentialService, link: SignedDelegationHop): Promise<SignedDelegationHop> {
    await credentials.registerLink(link, link.issuer, async (did) => (await documentOf(h, did)) as never, 'req');
    return link;
  }

  it('a custodial agent\'s own hand-off is kept, and the agent it went to re-delegates it, each signed with its KeyStore key and audited', async () => {
    const h = harness();
    const svc = await h.service.createService({ name: 'orders', domain: 'orders.example', requiredScopes: ['read:orders'], keyCustody: 'helix' }, h.context());
    const starter = await h.service.createAgent({ name: 'Starter', scopes: ['read:orders'], keyCustody: 'helix', maxDelegationDepth: 2 }, h.context());
    const delegator = await h.service.createAgent({ name: 'Delegator', scopes: ['read:orders'], keyCustody: 'helix', maxDelegationDepth: 1 }, h.context());
    const delegatee = await h.service.createAgent({ name: 'Delegatee', keyCustody: 'helix' }, h.context());
    const credentials = await credentialsFor(h);
    const root = await keep(h, credentials, await signHandOff(h, starter.did, delegator.did, svc.did));
    const { chain } = await credentials.issueHop(root.id, { invoker: delegatee.did, allowedAction: ['read:orders'] }, 'req-hop');
    expect(chain.map((hop) => hop.issuer)).toEqual([starter.did, delegator.did]);
    expect(await verifyDelegationChainProofs(chain, async (did) => (await documentOf(h, did)) as never)).toEqual({ ok: true });
    // The hand-off is signed through /sign, as the starter's SDK does; the hop below it by Helix, for the delegator.
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNATURE)).toEqual([
      expect.objectContaining({ actor: 'account:acc_1', subjectType: 'agent', did: starter.did }),
      expect.objectContaining({ actor: 'custodial-hop', subjectType: 'agent', did: delegator.did, requestId: 'req-hop' }),
    ]);
  });

  it('an owner (an account) signs its agent\'s attestations with its KeyStore key, ahead of any did_keys key, audited as an owner signature (stories rule 8)', async () => {
    const h = harness();
    const owner = await h.service.createOwner({ name: 'Acme', keyCustody: 'helix', didHosting: 'helix' }, h.context());
    expect(owner.did).toMatch(/:accounts:[0-9a-f]{32}$/);
    const agent = await h.service.createAgent({ name: 'Agent', scopes: ['read:orders'], keyCustody: 'helix', maxDelegationDepth: 3 }, h.context());
    const credentials = await credentialsFor(h);
    const [attestation] = await credentials.issueAttestations({ agentDid: agent.did, capabilities: ['write:orders'], issuerDid: owner.did }, 'req-owner');
    expect(attestation!.issuer).toBe(owner.did);
    // The agent's limit comes from its custody record, through the attached custodial keys.
    expect(attestation!.credentialSubject.maxDelegationDepth).toBe(3);
    expect((await verifyCapabilityAttestation(attestation, async (did) => (await documentOf(h, did)) as never, { subjectDid: agent.did })).ok).toBe(true);
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNATURE)).toEqual([expect.objectContaining({ actor: 'custodial-attestation', subjectType: 'owner', did: owner.did, requestId: 'req-owner' })]);
    // A self-custody owner signs for itself: Helix has no key for it.
    const selfOwner = await h.service.createOwner({ name: 'Own keys', keyCustody: 'self', didHosting: 'helix', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'kcfr0m8Bx1JeMSWgQd5zIlPAMv4YtBtQ_8fHQyGa9u8' } }, h.context());
    await expect(credentials.signerFor(selfOwner.did, 'req')).rejects.toMatchObject({ code: 'AGENT_KEY_NOT_FOUND' });
  });

  it('has no key for a self-custody agent (it signs its own hops), nor without the custodial keys attached', async () => {
    const h = harness();
    const self = await h.service.createAgent({ name: 'Own keys', keyCustody: 'self' }, h.context());
    const custodial = await h.service.createAgent({ name: 'Custodial', keyCustody: 'helix' }, h.context());
    const credentials = await credentialsFor(h);
    await expect(credentials.signerFor(self.did, 'req')).rejects.toMatchObject({ code: 'AGENT_KEY_NOT_FOUND' });
    await expect((await credentialsFor(h, false)).signerFor(custodial.did)).rejects.toMatchObject({ code: 'AGENT_KEY_NOT_FOUND' });
    expect((await credentials.signerFor(custodial.did)).did).toBe(custodial.did);
  });

  describe('maxDelegationDepth (Hop-Guard, rule C): each agent allows at most its depth of hops below it', () => {
    async function setup(depths: Array<number | undefined>) {
      const h = harness();
      const svc = await h.service.createService({ name: 'orders', domain: 'orders.example', requiredScopes: ['read:orders'], keyCustody: 'helix' }, h.context());
      const agents: string[] = [];
      for (const [index, depth] of depths.entries()) {
        agents.push((await h.service.createAgent({ name: `Agent ${index}`, scopes: ['read:orders'], keyCustody: 'helix', ...(depth === undefined ? {} : { maxDelegationDepth: depth }) }, h.context())).did);
      }
      const credentials = await credentialsFor(h);
      // The chain starts with a hand-off by an agent whose own depth never binds here.
      const starter = await h.service.createAgent({ name: 'Starter', scopes: ['read:orders'], keyCustody: 'helix', maxDelegationDepth: 5 }, h.context());
      const root = await keep(h, credentials, await signHandOff(h, starter.did, agents[0]!, svc.did));
      /** One child hop under `parentId`; the new hop's id. */
      const delegate = async (parentId: string, invoker: string) => (await credentials.issueHop(parentId, { invoker, allowedAction: ['read:orders'] }, 'req')).hop.id;
      return { h, svc, agents, credentials, root, delegate };
    }
    const exceeded = (message: string) => ({ code: 'MAX_DELEGATION_DEPTH_EXCEEDED', httpStatus: 400, message: expect.stringContaining(message) });

    it('an agent with depth 2 then 1 passes authority on twice; the third hop is refused by the first agent, before signing', async () => {
      const { agents, credentials, root, delegate } = await setup([2, 1, 0, 0]);
      const first = await delegate(root.id, agents[1]!);
      const second = await delegate(first, agents[2]!);
      const signerFor = vi.spyOn(credentials, 'signerFor');
      await expect(delegate(second, agents[3]!)).rejects.toMatchObject(exceeded(`${agents[0]} allows 2 delegation hop(s) below it`));
      expect(signerFor).not.toHaveBeenCalled();
    });

    it('the default depth 0 means the agent cannot delegate, whatever the agents above it allow', async () => {
      const { agents, root, delegate } = await setup([5, undefined, 0]);
      const first = await delegate(root.id, agents[1]!);
      await expect(delegate(first, agents[2]!)).rejects.toMatchObject(exceeded(`${agents[1]} allows 0 delegation hop(s) below it`));
      await expect(delegate(root.id, agents[2]!)).resolves.toBeDefined();
    });

    it('an agent upstream bounds its whole subtree, however much a later agent allows', async () => {
      const { agents, root, delegate } = await setup([1, 5, 0]);
      const first = await delegate(root.id, agents[1]!);
      await expect(delegate(first, agents[2]!)).rejects.toMatchObject(exceeded(`${agents[0]} allows 1 delegation hop(s) below it; this hop would be 2 below it`));
    });

    it('a hand-off an agent starts counts as one hop below it', async () => {
      const { h, svc, agents, credentials, delegate } = await setup([0, 1, 1]);
      await expect(keep(h, credentials, await signHandOff(h, agents[0]!, agents[1]!, svc.did))).rejects.toMatchObject(exceeded(`${agents[0]} allows 0`));
      const root = await keep(h, credentials, await signHandOff(h, agents[1]!, agents[2]!, svc.did));
      await expect(delegate(root.id, agents[0]!)).rejects.toMatchObject(exceeded(`${agents[1]} allows 1 delegation hop(s) below it; this hop would be 2 below it`));
    });

    it('an agent with no custody record here is not limited, nor is anyone when the custody keys give no depth', async () => {
      const { h, agents, credentials, root, delegate } = await setup([2, 1, 0]);
      const first = await delegate(root.id, agents[1]!);
      vi.spyOn(credentials, 'signerFor');
      // A foreign or did_keys invoker has no record: it adds no limit of its own.
      const foreign = 'did:web:elsewhere.example:agents:x';
      await expect(credentials.issueHop(first, { invoker: foreign, allowedAction: ['read:orders'] }, 'req')).resolves.toBeDefined();
      // An agent whose depth is 0 starts a hand-off once the custody keys give no depth.
      const handOff = await signHandOff(h, agents[2]!, agents[0]!, root.credentialSubject.invocationTarget);
      const keys = { signerFor: async () => undefined, isActiveAgent: async () => true };
      credentials.attachCustodialKeys(keys);
      await expect(keep(h, credentials, handOff)).resolves.toBeDefined();
    });
  });
});

describe('the enrollment event', () => {
  it('AGENT_ONBOARDED is logged when an agent becomes active, custodial or self-custody, and not for services', async () => {
    const h = harness();
    const custodial = await h.service.createAgent({ name: 'Custodial', scopes: ['read:orders'], keyCustody: 'helix' }, h.context());
    const key = clientKey();
    const created = await h.service.createAgent({ name: 'Own keys', scopes: ['read:orders'], keyCustody: 'self' }, h.context());
    expect(events(h, CustodyEvents.AGENT_ONBOARDED).map((event) => event['agentDid'])).toEqual([custodial.did]);
    const challenge = await h.service.enrollmentChallenge(created.enrollmentToken);
    await h.service.enroll({ enrollmentToken: created.enrollmentToken, publicKeyJwk: key.publicKeyJwk, signature: enrollmentSignature(key, challenge.did, challenge.kid, challenge.nonce) }, h.context({ actor: 'enrollment-token' }));
    await h.service.createService({ name: 'svc', domain: 'svc.example', requiredScopes: ['a'], keyCustody: 'helix' }, h.context());
    expect(events(h, CustodyEvents.AGENT_ONBOARDED)).toEqual([
      expect.objectContaining({ agentDid: custodial.did, credentialId: 'att:test:1' }),
      expect.objectContaining({ agentDid: created.did, credentialId: 'att:test:2' }),
    ]);
    // An agent with no scopes has no credential to name.
    const bare = await h.service.createAgent({ name: 'Bare', keyCustody: 'helix' }, h.context());
    expect(events(h, CustodyEvents.AGENT_ONBOARDED).at(-1)).toMatchObject({ agentDid: bare.did });
    expect(events(h, CustodyEvents.AGENT_ONBOARDED).at(-1)!['credentialId']).toBeUndefined();
  });

});

describe('Helix does not sign for a revoked agent', () => {
  const sign = (h: Harness, did: string) => h.service.sign(did, { payload: base64UrlEncode(new Uint8Array([1, 2, 3])) }, h.context({ actor: 'account:acc_1' }), 'agent');

  it('refuses with 403 AGENT_REVOKED once the agent is revoked (its DID deactivated), and audits the refusal', async () => {
    const h = harness();
    const agent = await h.service.createAgent({ name: 'Revocable', scopes: ['read:orders'], keyCustody: 'helix' }, h.context());
    await expect(sign(h, agent.did)).resolves.toMatchObject({ did: agent.did });
    await h.service.revokeAgent(agent.did, h.context());
    await expect(sign(h, agent.did)).rejects.toMatchObject({ code: 'AGENT_REVOKED', httpStatus: 403, message: `Helix does not sign for ${agent.did}: its DID is deactivated` });
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNING_REFUSED)).toEqual([expect.objectContaining({ did: agent.did, code: 'did_deactivated' })]);
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNATURE)).toHaveLength(1);
  });

  it('refuses once the DID is deactivated', async () => {
    const h = harness();
    const agent = await h.service.createAgent({ name: 'Gone', keyCustody: 'helix' }, h.context());
    await h.dids.deactivateDid(agent.did, new Date('2026-11-21T11:00:00Z'));
    await expect(sign(h, agent.did)).rejects.toMatchObject({ code: 'AGENT_REVOKED', httpStatus: 403, message: expect.stringContaining('its DID is deactivated') });
    expect(events(h, CustodyEvents.CUSTODIAL_SIGNING_REFUSED)).toEqual([expect.objectContaining({ did: agent.did, code: 'did_deactivated' })]);
  });

  it('signs for an agent whose DID is active', async () => {
    const h = harness();
    const agent = await h.service.createAgent({ name: 'Plain', keyCustody: 'helix' }, h.context());
    await expect(sign(h, agent.did)).resolves.toMatchObject({ did: agent.did });
  });
});
