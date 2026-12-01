// Copyright 2026 DgVerse LLP
// KYA-OS story L3-H: an in-memory consent world with real keys: the KeyStore holds the user keys, the
// credential service issues the hops onto per-issuer status lists, the revocation service revokes them.
import { vi } from 'vitest';
import { kyaos } from '@helixid/sdk-js';
import {
  EnvSigner,
  derivePublicKey,
  didKeyDocument,
  publicKeyToMultibase,
  type DIDDocument,
  type Signer,
} from '../../../../src/core/index.js';
import type { DidResolver } from '../../../../src/core/credentials/index.js';
import { VcRepository } from '../../../../src/repositories/vc.repository.js';
import { DidKeyRepository } from '../../../../src/repositories/did-key.repository.js';
import { WrappedKeyRepository } from '../../../../src/repositories/custody.repository.js';
import { ConsentRepository } from '../../../../src/repositories/consent.repository.js';
import { AesGcmKeyCustody } from '../../../../src/services/key-custody/key-custody.js';
import { CredentialService } from '../../../../src/services/credentials/credential.service.js';
import { StatusListPublisher, StatusListService } from '../../../../src/services/status-lists/status-list.service.js';
import { RevocationService } from '../../../../src/services/revocation/revocation.service.js';
import { DbKeyStore } from '../../../../src/services/custody/db-key-store.js';
import { UserKeyService, userKeyGrantsFrom } from '../../../../src/services/consent/user-key.service.js';
import { ConsentService, type ConsentPageOpening, type ConsentServiceOptions } from '../../../../src/services/consent/consent.service.js';
import {
  CONSENT_LOOKUP_TYP,
  CONSENT_PASS_TYP,
  CONSENT_REQUEST_TYP,
  CONSENT_WITHDRAWAL_TYP,
  signRequest,
} from '../../../../src/services/consent/signed-request.js';
import { InProcessCache } from '../../../../src/cache/InProcessCache.js';
import { TestAuditTrail } from '../../../utils/TestAuditTrail.js';
import { testDidDocument } from '../../../utils/didDocuments.js';

export const API = 'https://api.helix.test';

function keyed(hex: string, did?: string): { did: string; signer: Signer; publicKey: string } {
  const publicKey = derivePublicKey(hex);
  const id = did ?? `did:key:${publicKeyToMultibase(publicKey)}`;
  return { did: id, publicKey, signer: new EnvSigner({ did: id, envVar: 'K', env: { K: hex }, ...(id.startsWith('did:web:') ? { kid: 'key-1' } : {}) }) };
}

export const HELIX = keyed('1'.repeat(64));
export const SERVICE = keyed('3'.repeat(64), 'did:web:shop.example:services:aa11');
export const OTHER_SERVICE = keyed('4'.repeat(64), 'did:web:air.example:services:bb22');
export const STRANGER_SERVICE = keyed('6'.repeat(64), 'did:web:nobody.example:services:cc33');
export const AGENT = keyed('5'.repeat(64), 'did:web:helix.example:agents:dd44');
export const OTHER_AGENT = keyed('7'.repeat(64), 'did:web:helix.example:agents:ee55');

export interface WorldOptions {
  agentScopes?: Record<string, string[] | undefined>;
  consent?: Partial<ConsentServiceOptions>;
  /** Registered agent names, as `agentNameOf` reads them. */
  agentNames?: Record<string, string> | undefined;
}

export function consentWorld(options: WorldOptions = {}) {
  const documents: Record<string, DIDDocument> = {};
  for (const party of [HELIX, SERVICE, OTHER_SERVICE, STRANGER_SERVICE, AGENT, OTHER_AGENT]) documents[party.did] = testDidDocument(party.did, party.publicKey);
  const resolve = (async (did: string) => (did.startsWith('did:key:') ? didKeyDocument(did) : (documents[did] ?? null))) as unknown as DidResolver;
  let now = Date.now();
  const clock = (): number => now;
  const vcRepo = new VcRepository();
  const audit = new TestAuditTrail();
  const repo = new ConsentRepository();
  const keyTable = new WrappedKeyRepository();
  const keyStore = new DbKeyStore({ table: keyTable, keyEncryptionKey: 'ab'.repeat(32), clock: () => new Date(now) });
  const userKeys: UserKeyService = new UserKeyService({ repo, keyStore, grantsOf: (did) => userKeyGrantsFrom(credentials)(did), audit, clock });
  const publisher = new StatusListPublisher({
    repo: vcRepo,
    helixIssuerDid: HELIX.did,
    apiBaseUrl: API,
    signerFor: async (did) => (await userKeys.statusListSignerFor(did)) ?? (did === HELIX.did ? HELIX.signer : undefined),
    resolveDid: resolve,
    listTtlSeconds: 600,
    refreshBeforeSeconds: 60,
    signedCache: new InProcessCache<string>(),
    audit,
    clock,
  });
  const statusLists = new StatusListService({ publisher, repo: vcRepo, audit });
  const credentials: CredentialService = new CredentialService(
    vcRepo,
    statusLists,
    { resolveDID: vi.fn(async () => ({})), registerResolvedDID: vi.fn(async () => undefined) } as never,
    HELIX.signer,
    new DidKeyRepository(),
    new AesGcmKeyCustody('22'.repeat(32)),
    audit,
  );
  const revocations = new RevocationService({ repo: vcRepo, statusLists, resolveDid: resolve, audience: `${API}/v1/revocations`, clock });
  const known: Record<string, { name?: string }> = { [SERVICE.did]: { name: 'Shop' }, [OTHER_SERVICE.did]: {} };
  const consent = new ConsentService({
    repo,
    userKeys,
    credentials,
    revocations,
    resolveDid: resolve,
    apiBaseUrl: API,
    serviceOf: async (did) => known[did],
    agentScopesOf: async (did) => options.agentScopes?.[did],
    agentNameOf: async (did) => options.agentNames?.[did],
    audit,
    clock,
    ...options.consent,
  });

  /** The unsigned root grant a service fills from its catalog. */
  const grant = (overrides: { agent?: string; service?: string; scopes?: string[]; windowSeconds?: number } = {}): Record<string, unknown> => {
    const service = overrides.service ?? SERVICE.did;
    return {
      validUntil: new Date(now + (overrides.windowSeconds ?? 86400) * 1000).toISOString(),
      credentialSubject: {
        invoker: overrides.agent ?? AGENT.did,
        invocationTarget: service,
        parentCapability: service,
        allowedAction: overrides.scopes ?? ['orders:read'],
      },
    };
  };
  const signed = (body: Record<string, unknown>, signer: Signer, typ: string, path: string): Promise<string> =>
    signRequest(body, signer, typ, `${API}/v1/consent/${path}`, now);
  const requestJws = (body: Record<string, unknown>, signer: Signer = SERVICE.signer): Promise<string> =>
    signed({ serviceUserId: 'user-1', grant: grant(), ...body }, signer, CONSENT_REQUEST_TYP, 'requests');
  const lookupJws = (body: Record<string, unknown>, signer: Signer = AGENT.signer): Promise<string> => signed(body, signer, CONSENT_LOOKUP_TYP, 'grants');
  /** The agent asking about the request made for its challenge (`challengeRef`). */
  const challengeLookupJws = (body: Record<string, unknown>, signer: Signer = AGENT.signer): Promise<string> => signed(body, signer, CONSENT_LOOKUP_TYP, 'challenges');
  const withdrawalJws = (body: Record<string, unknown>, signer: Signer = SERVICE.signer): Promise<string> =>
    signed(body, signer, CONSENT_WITHDRAWAL_TYP, 'withdrawals');

  /**
   * The consent pass a service hands its logged-in user: for request `id` and
   * `userId`, signed by `signer`, living `ttlSeconds` (claims overridable).
   */
  const passJws = (id: string, options: { userId?: string; signer?: Signer; ttlSeconds?: number; claims?: Record<string, unknown> } = {}): Promise<string> =>
    signRequest(
      { consentRequestId: id, serviceUserId: options.userId ?? 'user-1', exp: Math.floor(now / 1000) + (options.ttlSeconds ?? 60), ...options.claims },
      options.signer ?? SERVICE.signer,
      CONSENT_PASS_TYP,
      `${API}/consent/${id}`,
      now,
    );
  /** The page as the user's browser opens it from the service's redirect: with a pass for `userId`. */
  /** The pass request `id`'s own service would sign for `userId` after its login. */
  const passFor = async (id: string, userId = 'user-1'): Promise<string> => {
    const serviceDid = (await repo.findRequest(id))?.serviceDid;
    const signer = [SERVICE, OTHER_SERVICE, STRANGER_SERVICE].find((service) => service.did === serviceDid)?.signer ?? SERVICE.signer;
    return passJws(id, { userId, signer });
  };
  const openPage = async (id: string, userId = 'user-1'): Promise<Extract<ConsentPageOpening, { kind: 'page' }>> => {
    const opened = await consent.openPage(id, { pass: await passFor(id, userId) });
    if (opened.kind !== 'page') throw new Error('the consent page did not open with a pass');
    return opened;
  };

  /** Request, page, click: the approved consent, for the whole time the service asks unless `duration` says less. */
  const consentTo = async (body: Record<string, unknown> = {}, signer: Signer = SERVICE.signer, duration = 'window', scopes?: string[]) => {
    const created = await consent.createRequest(await requestJws(body, signer), 'req-create');
    const page = await openPage(created.id, typeof body['serviceUserId'] === 'string' ? body['serviceUserId'] : 'user-1');
    const approved = await consent.approve(created.id, { cookieToken: page.pageToken, formToken: page.pageToken, grantDigest: page.request.grantDigest, duration, ...(scopes === undefined ? {} : { scopes }) }, 'req-approve');
    return { created, page, approved };
  };

  /** Reads a hop's bit the way a verifier does: the list's proof first (by its own issuer), then the bit. */
  const bitOf = async (credential: { credentialStatus: { statusListCredential: string; statusListIndex: string } }) => {
    const listId = publisher.listIdOfUrl(credential.credentialStatus.statusListCredential)!;
    const list = await statusLists.getSigned(listId);
    const read = await kyaos.verifier.readBitstringStatusList(list, { resolveDid: resolve as never });
    return { issuer: list.issuer, bit: Boolean(kyaos.verifier.readStatusBit(read.bits, Number(credential.credentialStatus.statusListIndex))) };
  };

  return {
    documents,
    resolve,
    vcRepo,
    audit,
    repo,
    keyTable,
    keyStore,
    userKeys,
    publisher,
    statusLists,
    credentials,
    revocations,
    consent,
    known,
    grant,
    requestJws,
    lookupJws,
    challengeLookupJws,
    withdrawalJws,
    passJws,
    passFor,
    openPage,
    consentTo,
    bitOf,
    advance: (seconds: number) => {
      now += seconds * 1000;
    },
    now: () => now,
  };
}

export type ConsentWorld = ReturnType<typeof consentWorld>;
