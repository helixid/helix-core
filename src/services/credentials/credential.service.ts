// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * Issuance side of KYA-OS story F-1: capability attestations and delegation
 * hops, each signed by the right Signer (the agent's controller, a key Helix
 * holds in custody, or an owner's SDK through a signed credential the request
 * carries), each with its own entry on its issuer's status list, and a copy of
 * each kept in the `vcs` table for the console.
 *
 * An agent has no identity credential (Harish, 2026-11-30): it is its DID,
 * its capability attestations (signed by the controller its DID document
 * names: its account's DID, or the Helix issuer where there are no accounts)
 * and its grants. Each attestation carries the agent's delegation depth
 * limit. No private key is read here: signing goes through a Signer.
 */

import {
  CAPABILITY_ATTESTATION_TYPE,
  DELEGATION_CREDENTIAL_TYPE,
  DIDDeactivatedError,
  ErrorCode,
  HelixError,
  MaxDelegationDepthExceededError,
  buildCapabilityAttestation,
  buildDelegationHop,
  canonicalize,
  credentialDigest,
  delegationRef,
  UNKNOWN_DELEGATION_REF,
  evaluateDelegationChain,
  invokerOf,
  publicDid,
  resolveDID as resolveDIDCore,
  rootHopInput,
  verifyCapabilityAttestation,
  verifyDelegationHop,
  type BitstringStatusEntry,
  type AuditEventInput,
  type AuditTrail,
  type Caveat,
  type JwsDidDocument,
  type PartyRef,
  type Signer,
  type SignedCapabilityAttestation,
  type SignedDelegationHop,
} from '../../core/index.js';
import type { DidResolver } from '../../core/credentials/index.js';

const DID_PATTERN = /^did:[^\r\n]+$/;

/** A `public_did` reference, or nothing when the value is not a DID: the event then names no party rather than failing validation. */
function didRef(value: unknown): PartyRef | undefined {
  return typeof value === 'string' && DID_PATTERN.test(value) ? publicDid(value) : undefined;
}

function reportAuditFailure(error: unknown): void {
  console.error('AUDIT_RECORD_FAILED', error instanceof Error ? error.message : String(error));
}
import type { VcRepository, VCRecord } from '../../repositories/vc.repository.js';
import type { DidKeyRepository } from '../../repositories/did-key.repository.js';
import type { IKeyCustody } from '../key-custody/key-custody.js';
import type { IDIDService } from '../did/IDIDService.js';
import { CustodySigner } from './custody-signer.js';
import { CUSTODIAL_SIGNING_SUBJECTS, type CustodialKeys, type CustodialSigningUse } from '../custody/custodial-keys.js';
import type { BoundWindow, HopReissueInput, HopReissueResult, HopReissuer, KidHopsInput, PendingIssuerHop } from '../custody/hop-reissue.js';

/** The two years a credential lives by default; attestations and hops may be shorter. */
const DEFAULT_VALID_MS = 2 * 365 * 24 * 60 * 60 * 1000;

export type CredentialStatus = 'active' | 'revoked' | 'expired';

export interface StoredCredential<T = Record<string, unknown>> {
  vcId: string;
  status: CredentialStatus;
  credential: T;
  revokedAt: string | null;
}

/** The Helix copy of everything issued to one agent (story F-1 point 7). */
export interface AgentCredentials {
  agentDid: string;
  attestations: StoredCredential<SignedCapabilityAttestation>[];
  hops: StoredCredential<SignedDelegationHop>[];
}

/** What revoking an agent revoked: its attestations, and the links it issued with every link below them. */
export interface RevokedAgentCredentials {
  agentDid: string;
  attestations: string[];
  links: string[];
}

export interface IssueAttestationsInput {
  agentDid: string;
  capabilities: readonly string[];
  validUntil?: Date | null;
  /**
   * The DID that issues the attestations: the agent's controller. Helix must
   * hold its key. Default: the `controller` the agent's DID document names,
   * so Helix's own key signs an attestation only where Helix is the
   * controller (a deployment without accounts, or a DID with no controller).
   */
  issuerDid?: string | undefined;
  /**
   * The agent's delegation depth limit, written on every attestation.
   * Default: the limit its custody record holds, else 0.
   */
  maxDelegationDepth?: number | undefined;
  /** An explicit Signer, over `issuerDid`. An owner signs through the SDK instead (see `registerAttestation`). */
  signer?: Signer;
}

/** The grant a user signs at consent (`issueUserRootHop`); the signer is the user's key. */
export interface IssueUserRootHopInput {
  invoker: string;
  invocationTarget: string;
  allowedAction: readonly string[];
  caveats?: readonly Caveat[];
  validUntil: string;
}

export interface IssueHopInput {
  invoker: string;
  allowedAction: readonly string[];
  caveats?: readonly Caveat[];
  validUntil?: string;
}

/**
 * What this service needs for status: an entry on the issuing DID's own list
 * (story L3-C: one signed list per issuer), and revocation; `revokeMany`
 * revokes a cascade in one transaction when the store offers it.
 */
export interface CredentialStatusStore {
  claimStatusListEntry(issuerDid?: string): Promise<{ statusListCredentialUrl: string; statusListIndex: number }>;
  revokeVC(vcId: string, requestId: string): Promise<{ vcId: string; revoked: true; revokedAt: string }>;
  revokeMany?(vcIds: readonly string[], context: { requestId: string }): Promise<unknown>;
  /** Whether `entry` is one this deployment handed out on `issuerDid`'s own list. Absent: no link signed elsewhere can be stored. */
  ownsEntry?(issuerDid: string, entry: { statusListCredential: string; statusListIndex: string }): Promise<boolean>;
}

export type CredentialVcRepository = Pick<VcRepository, 'createVc' | 'findByVcId' | 'findMany' | 'findActiveBySubjectDid' | 'findActiveChildren'>;

function statusOf(record: VCRecord): CredentialStatus {
  if (record.revokedAt) return 'revoked';
  if (record.expiresAt && record.expiresAt.getTime() <= Date.now()) return 'expired';
  return 'active';
}

function stored<T>(record: VCRecord): StoredCredential<T> {
  const json = typeof record.vcJson === 'string' ? JSON.parse(record.vcJson) : record.vcJson;
  return {
    vcId: record.vcId,
    status: statusOf(record),
    credential: json as T,
    revokedAt: record.revokedAt?.toISOString() ?? null,
  };
}

/**
 * When a hop was issued: its proof's `created`, stamped by the API that
 * signed it, as the key windows are (story C-E); the row's time only for a
 * hop without one. Database clocks are not mixed with the API's.
 */
function issuedAt(record: VCRecord): number | undefined {
  const created = (stored<SignedDelegationHop>(record).credential.proof as { created?: unknown } | undefined)?.created;
  const at = typeof created === 'string' ? Date.parse(created) : Number.NaN;
  return Number.isNaN(at) ? record.createdAt?.getTime() : at;
}

/** Whether a hop record was issued while the key of `bound` was current (story C-E point 4). */
function issuedIn(record: VCRecord, bound: BoundWindow | undefined): boolean {
  if (!bound) return true;
  const at = issuedAt(record);
  if (at === undefined) return false;
  return at >= bound.from.getTime() && (bound.until === null || at < bound.until.getTime());
}

/** The grant a hop carries, apart from its id, status entry and proof: what a reissue keeps. */
function grantOf(hop: SignedDelegationHop): string {
  const subject = hop.credentialSubject;
  return JSON.stringify([
    hop.issuer,
    subject.invoker ?? subject.controller,
    subject.parentCapability,
    subject.invocationTarget,
    [...subject.allowedAction].sort(),
    subject.caveats ?? [],
    hop.validFrom ?? null,
    hop.validUntil,
  ]);
}

export class CredentialService implements HopReissuer {
  private custodialKeys: CustodialKeys | undefined;

  constructor(
    private readonly vcRepo: CredentialVcRepository,
    private readonly statusStore: CredentialStatusStore,
    private readonly didService: Pick<IDIDService, 'resolveDID' | 'registerResolvedDID'>,
    private readonly helixSigner: Signer,
    private readonly keyRepository: Pick<DidKeyRepository, 'findByDid'>,
    private readonly keyCustody: IKeyCustody,
    private readonly auditTrail: AuditTrail,
  ) {}

  /** Records one typed audit event (KYA-OS A-1); a failure to record never breaks the request. */
  private audit(input: AuditEventInput): void {
    try {
      this.auditTrail.record(input).catch(reportAuditFailure);
    } catch (error) {
      reportAuditFailure(error);
    }
  }

  /**
   * `delegation.issued` for a credential this platform now holds (capability
   * attestation or delegation hop): named by its SPEC 7.8 reference with its
   * digest; `parentRef` names the hop it derives from.
   */
  private auditIssued(credential: unknown, subjectDid: string, name: 'issued' | 'registered' | 'renewed' | 'reissued', requestId: string, parentRef?: string): void {
    const record = credential as Record<string, unknown>;
    const ref = delegationRef(credential) ?? UNKNOWN_DELEGATION_REF;
    const digest = credentialDigest(credential);
    const actor = didRef(record['issuer']);
    const resource = didRef(subjectDid);
    this.audit({
      eventType: 'delegation.issued',
      action: { category: 'credential', name },
      outcome: 'succeeded',
      correlationId: requestId,
      ...(actor !== undefined ? { actor } : {}),
      ...(resource !== undefined ? { resource } : {}),
      authorization: { source: 'delegation', decision: 'allowed', delegationRef: ref, ...(digest !== undefined ? { delegationCredentialDigest: digest } : {}) },
      details: { family: 'delegation', phase: 'issued', delegationRef: ref, ...(parentRef !== undefined ? { parentRef } : {}) },
    });
  }

  /** The Helix issuer DID, the responsible party of record when an agent has no owner DID. */
  get issuerDid(): string {
    return this.helixSigner.did;
  }

  /** A fresh entry on the issuing DID's own status list, as the credential carries it. */
  private async statusEntry(issuerDid: string): Promise<BitstringStatusEntry> {
    const entry = await this.statusStore.claimStatusListEntry(issuerDid);
    return {
      id: `${entry.statusListCredentialUrl}#${entry.statusListIndex}`,
      type: 'BitstringStatusListEntry',
      statusPurpose: 'revocation',
      statusListIndex: entry.statusListIndex.toString(),
      statusListCredential: entry.statusListCredentialUrl,
    };
  }

  private static validUntil(value: Date | null | undefined): string {
    if (value === null) return new Date(Date.now() + DEFAULT_VALID_MS).toISOString();
    return (value ?? new Date(Date.now() + DEFAULT_VALID_MS)).toISOString();
  }

  /**
   * KYA-OS story F-3: agents and services created through the custody routes
   * keep their key in the KeyStore, not in did_keys. With this attached, Helix
   * signs a delegation hop for such a subject when its key custody is
   * `helix`, through a KeyStoreSigner (stories rule 8), audited as a
   * custodial signature; a custodial agent delegates exactly as an agent
   * whose key is in did_keys does.
   */
  attachCustodialKeys(keys: CustodialKeys): void {
    this.custodialKeys = keys;
  }

  /**
   * The Signer for `did`: the Helix issuer, the KeyStore key of an active
   * custodial agent, service or owner (F-3; stories rule 8), else a key a
   * pre-F-3 deployment still holds in did_keys. A self-custody subject's key
   * never reaches Helix: it signs its own hops.
   */
  async signerFor(did: string, requestId = 'unspecified', purpose: CustodialSigningUse['purpose'] = 'hop'): Promise<Signer> {
    if (did === this.helixSigner.did) return this.helixSigner;
    for (const subjectType of CUSTODIAL_SIGNING_SUBJECTS) {
      const signer = await this.custodialKeys?.signerFor(did, subjectType, { requestId, purpose });
      if (signer) return signer;
    }
    const record = await this.keyRepository.findByDid(did);
    if (record) return new CustodySigner(did, record, this.keyCustody);
    throw new HelixError(ErrorCode.AGENT_KEY_NOT_FOUND, `No key held for ${did}`, 404);
  }

  /** `vcs.subjectDid` is a foreign key onto `dids`: a DID this server has only seen in a credential is registered first. */
  private async ensureSubjectRegistered(did: string, requestId: string): Promise<void> {
    try {
      await this.didService.resolveDID(did, requestId);
    } catch (error: unknown) {
      if (!(error instanceof HelixError) || error.code !== ErrorCode.DID_NOT_FOUND) throw error;
      let resolved: Awaited<ReturnType<typeof resolveDIDCore>>;
      try {
        resolved = await resolveDIDCore(did);
      } catch {
        throw new HelixError(ErrorCode.VC_SUBJECT_DID_NOT_FOUND, 'Subject DID not found', 404);
      }
      await this.didService.registerResolvedDID(did, resolved, 'agent', requestId);
    }
  }

  private async store(
    credential: { id: string; credentialSubject: { id?: string }; validUntil?: string; credentialStatus: BitstringStatusEntry },
    subjectDid: string,
    scopes: string[] | undefined,
    parentVcId: string | undefined,
    requestId: string,
    name: 'issued' | 'registered' | 'renewed' | 'reissued' = 'issued',
    userDid: string | null = null,
    auditParent?: string,
  ): Promise<void> {
    await this.ensureSubjectRegistered(subjectDid, requestId);
    const index = Number(credential.credentialStatus.statusListIndex);
    const record = credential as unknown as Record<string, unknown>;
    const types = record['type'] as string[];
    await this.vcRepo.createVc({
      vcId: credential.id,
      subjectDid,
      subjectType: 'agent',
      vcJson: credential,
      privilegeScopes: scopes,
      statusListIndex: Number.isInteger(index) ? index : 0,
      expiresAt: credential.validUntil ? new Date(credential.validUntil) : null,
      parentVcId,
      vcType: types.find((type) => type !== 'VerifiableCredential') ?? null,
      issuerDid: record['issuer'] as string,
      userDid,
      scopeKey: scopes ? [...new Set(scopes)].sort().join(' ') : null,
    });
    this.auditIssued(credential, subjectDid, name, requestId, parentVcId ?? auditParent);
  }

  /**
   * The controller the agent's DID document names (its account's DID), or
   * undefined when the document names none, names the agent itself (a
   * document that controls itself names no one else), is not the agent's
   * document, or this server has no record of the DID.
   */
  private async controllerOf(agentDid: string, requestId: string): Promise<string | undefined> {
    let resolved: Awaited<ReturnType<IDIDService['resolveDID']>>;
    try {
      resolved = await this.didService.resolveDID(agentDid, requestId);
    } catch (error: unknown) {
      if (error instanceof HelixError && error.code === ErrorCode.DID_NOT_FOUND) return undefined;
      throw error;
    }
    const document = resolved.didDocument as { id?: unknown; controller?: unknown } | undefined;
    if (document?.id !== agentDid) return undefined;
    const controller = document.controller;
    return typeof controller === 'string' && DID_PATTERN.test(controller) && controller !== agentDid ? controller : undefined;
  }

  /**
   * Who signs an agent's capability attestations when no Signer is given
   * (Harish, 2026-11-28: Helix's own key signs no credential): the named
   * issuer, else the controller the agent's DID document names (its
   * account's DID). With neither, the Helix issuer, the controller of record
   * on a deployment without accounts.
   */
  private async attestationSigner(input: IssueAttestationsInput, requestId: string): Promise<Signer> {
    if (input.signer) return input.signer;
    const issuer = input.issuerDid ?? (await this.controllerOf(input.agentDid, requestId));
    return issuer === undefined || issuer === this.helixSigner.did ? this.helixSigner : this.signerFor(issuer, requestId, 'attestation');
  }

  /** The agent's delegation depth limit as its custody record holds it, or undefined for an agent with none here. */
  private async recordedDelegationDepth(agentDid: string): Promise<number | undefined> {
    return this.custodialKeys?.maxDelegationDepthOf?.(agentDid);
  }

  /**
   * One attestation per capability, signed by the agent's controller (see
   * `attestationSigner`), each on that issuer's own status list and each
   * carrying the agent's delegation depth limit (Harish, 2026-11-30: the
   * limit sits in every base visa).
   */
  async issueAttestations(input: IssueAttestationsInput, requestId: string): Promise<SignedCapabilityAttestation[]> {
    const signer = await this.attestationSigner(input, requestId);
    const maxDelegationDepth = input.maxDelegationDepth ?? (await this.recordedDelegationDepth(input.agentDid)) ?? 0;
    const issued: SignedCapabilityAttestation[] = [];
    for (const capability of input.capabilities) {
      const statusEntry = await this.statusEntry(signer.did);
      const attestation = await buildCapabilityAttestation(
        {
          subjectDid: input.agentDid,
          capability,
          validUntil: CredentialService.validUntil(input.validUntil),
          statusEntry,
          maxDelegationDepth,
        },
        signer,
      );
      await this.store(attestation, input.agentDid, [capability], undefined, requestId);
      issued.push(attestation);
    }
    return issued;
  }

  /**
   * An attestation the owner signed through the SDK (self-custody: the key
   * stayed with the owner). Verified against the issuer's DID document
   * before Helix keeps a copy; the subject must be `agentDid`. For an agent
   * whose custody record holds a delegation depth limit, the attestation
   * must carry that same limit.
   */
  async registerAttestation(agentDid: string, value: unknown, requestId: string): Promise<SignedCapabilityAttestation> {
    const verdict = await verifyCapabilityAttestation(
      value,
      async (did) => (await resolveDIDCore(did)) as unknown as JwsDidDocument,
      { subjectDid: agentDid },
    );
    if (!verdict.ok) {
      throw new HelixError(ErrorCode.VALIDATION_ERROR, `attestation refused: ${verdict.reason}: ${verdict.message}`, 400);
    }
    const recorded = await this.recordedDelegationDepth(agentDid);
    if (recorded !== undefined && verdict.maxDelegationDepth !== recorded) {
      throw new HelixError(
        ErrorCode.VALIDATION_ERROR,
        `attestation refused: credentialSubject.maxDelegationDepth must be ${recorded}, the agent's delegation depth limit`,
        400,
      );
    }
    if (await this.vcRepo.findByVcId(verdict.credential.id)) {
      throw new HelixError(ErrorCode.VALIDATION_ERROR, 'attestation already registered', 409);
    }
    await this.store(verdict.credential, agentDid, [verdict.capability], undefined, requestId, 'registered');
    return verdict.credential;
  }

  /**
   * Revokes one credential through the status store (story L3-C: its bit on
   * the issuer's list, and the revocation signal). Hops are revoked with
   * every hop below them through `revokeHop`; an agent as a whole through
   * `revokeAgent`.
   */
  async revokeVC(vcId: string, requestId: string): Promise<{ vcId: string; revoked: true; revokedAt: string }> {
    return this.statusStore.revokeVC(vcId, requestId);
  }

  /**
   * Revokes an agent's credentials (Harish, 2026-11-30): every active
   * capability attestation it holds, and every active link it issued, each
   * with every link below it. Its DID is deactivated by the caller where
   * Helix hosts it (`CustodyService.revokeAgent`); links given to the agent
   * by others are theirs to revoke.
   */
  async revokeAgent(agentDid: string, requestId: string): Promise<RevokedAgentCredentials> {
    const attestations: string[] = [];
    for (const record of await this.vcRepo.findActiveBySubjectDid(agentDid, CAPABILITY_ATTESTATION_TYPE)) {
      await this.statusStore.revokeVC(record.vcId, requestId);
      attestations.push(record.vcId);
    }
    const links: string[] = [];
    for (const link of await this.linksIssuedBy(agentDid)) {
      if (link.status !== 'active' || links.includes(link.vcId)) continue;
      links.push(...(await this.revokeHop(link.vcId, requestId)));
    }
    return { agentDid, attestations, links };
  }

  /** Revokes every active attestation of `capability` for the agent through the status list. */
  async revokeAttestation(agentDid: string, capability: string, requestId: string): Promise<string[]> {
    const active = await this.vcRepo.findActiveBySubjectDid(agentDid, CAPABILITY_ATTESTATION_TYPE);
    const matching = active.filter((record) => stored<SignedCapabilityAttestation>(record).credential.credentialSubject.capability === capability);
    if (matching.length === 0) {
      throw new HelixError(ErrorCode.VC_NOT_FOUND, `No active attestation of ${capability} for ${agentDid}`, 404);
    }
    const revoked: string[] = [];
    for (const record of matching) {
      await this.statusStore.revokeVC(record.vcId, requestId);
      revoked.push(record.vcId);
    }
    return revoked;
  }

  /**
   * Refuses a hop to an agent this server knows but has revoked, before
   * anything is signed: a revoked agent's DID is deactivated (410
   * `DID_DEACTIVATED`). An invoker this server has no record of is not
   * refused here: the deployment's route authorizer decides about unknown DIDs.
   */
  private async assertInvokerNotRevoked(invoker: string, requestId: string): Promise<void> {
    try {
      await this.didService.resolveDID(invoker, requestId);
    } catch (error: unknown) {
      if (error instanceof HelixError && error.code === ErrorCode.DID_DEACTIVATED) throw new DIDDeactivatedError(invoker);
      if (!(error instanceof HelixError) || error.code !== ErrorCode.DID_NOT_FOUND) throw error;
    }
  }

  /**
   * Hop-Guard, `maxDelegationDepth` (rule C): every agent Helix holds a
   * custody record for allows at most its recorded depth N of hops below its
   * own position. The root issuer sits at position -1 and the invoker of hop j
   * at position j; the new hop goes at position k = `invokers.length` and is
   * refused when k - p > N for any of them, so an agent with N = 0 cannot
   * delegate at all. An agent with no custody record here is not limited.
   * Only hops Helix signs pass here: a self-custody agent's own hops never
   * reach Helix.
   */
  private async assertDelegationDepth(rootIssuer: string, invokers: readonly string[]): Promise<void> {
    const keys = this.custodialKeys;
    if (keys?.maxDelegationDepthOf === undefined) return;
    const k = invokers.length;
    const parties: Array<[string, number]> = [[rootIssuer, -1], ...invokers.map((did, position): [string, number] => [did, position])];
    for (const [did, position] of parties) {
      const limit = await keys.maxDelegationDepthOf(did);
      if (limit !== undefined && k - position > limit) {
        throw new MaxDelegationDepthExceededError(
          `maxDelegationDepth: ${did} allows ${limit} delegation hop(s) below it; this hop would be ${k - position} below it`,
        );
      }
    }
  }

  /**
   * The grant a user's own did:key signs at consent: `issuer` is the user,
   * never Helix nor the service; the entry goes on the user's own status
   * list, which the same key signs. Only the consent service calls this,
   * with the Signer of the user key the click unlocked, so no route can sign
   * as a user. One grant per approval, valid as long as the user chose.
   *
   * This and an agent's own hand-off (`registerLink`) are the only ways a
   * chain starts: Helix never signs the first link of a chain itself.
   */
  async issueUserRootHop(signer: Signer, input: IssueUserRootHopInput, requestId: string): Promise<SignedDelegationHop> {
    const statusEntry = await this.statusEntry(signer.did);
    const hop = await buildDelegationHop(
      rootHopInput({
        invoker: input.invoker,
        invocationTarget: input.invocationTarget,
        allowedAction: input.allowedAction,
        ...(input.caveats === undefined ? {} : { caveats: input.caveats }),
        validUntil: input.validUntil,
        statusEntry,
        // The first link of a consent chain: the user is who the chain acts on behalf of.
        onBehalfOf: signer.did,
        issuerType: 'user',
      }),
      signer,
    );
    const evaluation = evaluateDelegationChain([hop]);
    if (!evaluation.ok) {
      throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, evaluation.reasons.join('; '), 400);
    }
    await this.store(hop, input.invoker, [...input.allowedAction], undefined, requestId, 'issued', signer.did);
    return hop;
  }

  /**
   * The first links `issuerDid` signed (a user's grants), oldest first, each
   * with its status; only those given to `agentDid` when it is named.
   */
  async grantsIssuedBy(issuerDid: string, agentDid?: string): Promise<StoredCredential<SignedDelegationHop>[]> {
    const records = await this.vcRepo.findMany({ issuerDid, ...(agentDid === undefined ? {} : { subjectDid: agentDid }) });
    return records
      .filter((record) => record.vcType === DELEGATION_CREDENTIAL_TYPE && !record.parentVcId)
      .sort((a, b) => (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0) || a.vcId.localeCompare(b.vcId))
      .map((record) => stored<SignedDelegationHop>(record));
  }

  /** Every link `issuerDid` signed (first links and links under others), oldest first, each with its status. */
  async linksIssuedBy(issuerDid: string): Promise<StoredCredential<SignedDelegationHop>[]> {
    const records = await this.vcRepo.findMany({ issuerDid });
    return records
      .filter((record) => record.vcType === DELEGATION_CREDENTIAL_TYPE)
      .sort((a, b) => (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0) || a.vcId.localeCompare(b.vcId))
      .map((record) => stored<SignedDelegationHop>(record));
  }

  /** The first links given to `agentDid` (whoever signed them), oldest first, each with its status. */
  async grantsGivenTo(agentDid: string): Promise<StoredCredential<SignedDelegationHop>[]> {
    const records = await this.vcRepo.findMany({ subjectDid: agentDid });
    return records
      .filter((record) => record.vcType === DELEGATION_CREDENTIAL_TYPE && !record.parentVcId)
      .sort((a, b) => (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0) || a.vcId.localeCompare(b.vcId))
      .map((record) => stored<SignedDelegationHop>(record));
  }

  /**
   * Keeps the copy of a link its issuer signed itself, in its SDK (Harish,
   * 2026-11-29: every credential has its copy here). `signerDid` is who sent
   * it, in a request it signed. Stored only when it is what Helix would have
   * signed itself:
   *
   * - the link passes the schema and its own proof, and its issuer sent it;
   * - its revocation entry is one this deployment handed out on the
   *   issuer's own list, and no other credential uses it;
   * - a first link is an agent's hand-off (`issuerType: agent`, on behalf of
   *   the agent itself); a user's grant is signed only at consent;
   * - a link under another names a stored, active parent that was delegated
   *   to the issuer, keeps who the chain acts for, does not widen it, stays
   *   inside every agent's delegation depth above it, and names an invoker
   *   that is not a revoked agent.
   *
   * Sending the same link again changes nothing.
   */
  async registerLink(link: unknown, signerDid: string, resolveDid: DidResolver, requestId: string): Promise<{ id: string; stored: boolean }> {
    const refuse = (message: string, status = 400): never => {
      throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, message, status);
    };
    const verdict = await verifyDelegationHop(link, resolveDid);
    if (!verdict.ok) return refuse(`the link does not verify: ${verdict.reason}${verdict.message === undefined ? '' : `: ${verdict.message}`}`);
    const hop = link as SignedDelegationHop;
    const subject = hop.credentialSubject;
    if (hop.issuer !== signerDid) return refuse(`a link is stored by the agent that signed it: this one is ${hop.issuer}'s, sent by ${signerDid}`, 403);
    const invoker = invokerOf(hop);
    if (invoker === undefined) return refuse('the link names no invoker');
    const existing = await this.vcRepo.findByVcId(hop.id);
    if (existing) {
      if (canonicalize(stored<SignedDelegationHop>(existing).credential) === canonicalize(hop)) return { id: hop.id, stored: false };
      throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, `another credential is stored as ${hop.id}`, 409);
    }
    const entry = hop.credentialStatus;
    if ((await this.statusStore.ownsEntry?.(hop.issuer, entry)) !== true) {
      return refuse(`the link's revocation entry is not one handed out on ${hop.issuer}'s own list here`);
    }
    const sameEntry = (await this.vcRepo.findMany({ issuerDid: hop.issuer })).some((record) => {
      const status = (stored<{ credentialStatus?: { statusListCredential?: string; statusListIndex?: string } }>(record).credential).credentialStatus;
      return status?.statusListCredential === entry.statusListCredential && String(status.statusListIndex) === String(entry.statusListIndex);
    });
    if (sameEntry) throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, 'another credential already uses that revocation entry', 409);
    await this.assertInvokerNotRevoked(invoker, requestId);
    const first = subject.parentCapability === subject.invocationTarget;
    let parentChain: SignedDelegationHop[] = [];
    if (first) {
      if (subject.issuerType !== 'agent' || subject.onBehalfOf !== hop.issuer) {
        return refuse('a first link an agent signs is a hand-off: issuerType agent, onBehalfOf the agent itself');
      }
      await this.assertDelegationDepth(hop.issuer, []);
    } else {
      const parentRecord = await this.vcRepo.findByVcId(subject.parentCapability);
      if (!parentRecord || parentRecord.vcType !== DELEGATION_CREDENTIAL_TYPE) {
        throw new HelixError(ErrorCode.DELEGATION_PARENT_VC_NOT_FOUND, `No delegation hop ${subject.parentCapability}`, 404);
      }
      if (statusOf(parentRecord) !== 'active') return refuse(`Delegation hop ${subject.parentCapability} is ${statusOf(parentRecord)}`);
      parentChain = await this.chainOf(subject.parentCapability);
      const parent = parentChain[parentChain.length - 1]!;
      if (invokerOf(parent) !== hop.issuer) return refuse(`${subject.parentCapability} was not delegated to ${hop.issuer}`, 403);
      const root = parentChain[0]!;
      if (subject.issuerType !== 'agent' || subject.onBehalfOf !== (root.credentialSubject.onBehalfOf ?? root.issuer)) {
        return refuse('a link under another is issued by an agent, on behalf of whoever issued the first link');
      }
      await this.assertDelegationDepth(root.issuer, parentChain.map((ancestor) => invokerOf(ancestor) ?? ''));
    }
    const evaluation = evaluateDelegationChain([...parentChain, hop]);
    if (!evaluation.ok) return refuse(evaluation.reasons.join('; '));
    await this.store(hop, invoker, [...subject.allowedAction], first ? undefined : subject.parentCapability, requestId, 'registered');
    return { id: hop.id, stored: true };
  }

  /** The chain a stored hop sits on, root to leaf, by following `parentVcId`. */
  async chainOf(hopId: string): Promise<SignedDelegationHop[]> {
    const chain: SignedDelegationHop[] = [];
    let current = await this.vcRepo.findByVcId(hopId);
    while (current) {
      if (chain.length >= 10) {
        throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, 'stored chain exceeds the maximum depth', 400);
      }
      chain.unshift(stored<SignedDelegationHop>(current).credential);
      current = current.parentVcId ? await this.vcRepo.findByVcId(current.parentVcId) : null;
    }
    return chain;
  }

  /**
   * A child hop under the stored hop `parentId`, signed by the parent's
   * invoker (continuity: you may only re-delegate what was delegated to your
   * key), refused before signing when the new invoker is a revoked agent,
   * when it would exceed an agent's `maxDelegationDepth` above it, or when it
   * would not attenuate the chain.
   */
  async issueHop(parentId: string, input: IssueHopInput, requestId: string): Promise<{ hop: SignedDelegationHop; chain: SignedDelegationHop[] }> {
    const parentRecord = await this.vcRepo.findByVcId(parentId);
    if (!parentRecord || parentRecord.vcType !== DELEGATION_CREDENTIAL_TYPE) {
      throw new HelixError(ErrorCode.DELEGATION_PARENT_VC_NOT_FOUND, `No delegation hop ${parentId}`, 404);
    }
    if (statusOf(parentRecord) !== 'active') {
      throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, `Delegation hop ${parentId} is ${statusOf(parentRecord)}`, 400);
    }
    const parentChain = await this.chainOf(parentId);
    const parent = parentChain[parentChain.length - 1]!;
    const delegate = parent.credentialSubject.invoker ?? parent.credentialSubject.controller!;
    await this.assertInvokerNotRevoked(input.invoker, requestId);
    await this.assertDelegationDepth(parentChain[0]!.issuer, parentChain.map((hop) => invokerOf(hop) ?? ''));
    const signer = await this.signerFor(delegate, requestId);
    const statusEntry = await this.statusEntry(signer.did);
    const hop = await buildDelegationHop(
      {
        invoker: input.invoker,
        parentCapability: parent.credentialSubject.id,
        invocationTarget: parent.credentialSubject.invocationTarget,
        allowedAction: input.allowedAction,
        ...(input.caveats === undefined ? {} : { caveats: input.caveats }),
        validUntil: input.validUntil ?? parent.validUntil,
        statusEntry,
        // A link under another: on behalf of whoever issued the first link, and signed by the agent that held the parent.
        onBehalfOf: parentChain[0]!.credentialSubject.onBehalfOf ?? parentChain[0]!.issuer,
        issuerType: 'agent',
      },
      signer,
    );
    const chain = [...parentChain, hop];
    const evaluation = evaluateDelegationChain(chain);
    if (!evaluation.ok) {
      throw new HelixError(ErrorCode.DELEGATION_CHAIN_INVALID, evaluation.reasons.join('; '), 400);
    }
    await this.store(hop, input.invoker, [...input.allowedAction], parentId, requestId);
    return { hop, chain };
  }

  /** Revokes a hop and, cascading (SPEC.md §6.5), every active hop below it. */
  async revokeHop(hopId: string, requestId: string): Promise<string[]> {
    const record = await this.vcRepo.findByVcId(hopId);
    if (!record || record.vcType !== DELEGATION_CREDENTIAL_TYPE) {
      throw new HelixError(ErrorCode.VC_NOT_FOUND, `No delegation hop ${hopId}`, 404);
    }
    // The hop first, then every active descendant, parents before children.
    const order: string[] = [];
    const walk = async (id: string): Promise<void> => {
      const current = await this.vcRepo.findByVcId(id);
      if (current && !current.revokedAt) order.push(id);
      for (const child of await this.vcRepo.findActiveChildren(id)) await walk(child.vcId);
    };
    await walk(hopId);
    if (order.length === 0) return [];
    if (this.statusStore.revokeMany !== undefined) {
      // One transaction for the whole cascade (story L3-C point 5).
      await this.statusStore.revokeMany(order, { requestId });
      return order;
    }
    for (const id of order) await this.statusStore.revokeVC(id, requestId);
    return order;
  }

  /** The active hops delegated to `did` while the key of `bound` was current, oldest first. */
  private async hopsBoundTo(did: string, bound: BoundWindow | undefined): Promise<VCRecord[]> {
    const hops = await this.vcRepo.findActiveBySubjectDid(did, DELEGATION_CREDENTIAL_TYPE);
    return hops
      .filter((record) => issuedIn(record, bound) && invokerOf(stored<SignedDelegationHop>(record).credential) === did)
      .sort((a, b) => (issuedAt(a) ?? 0) - (issuedAt(b) ?? 0));
  }

  /**
   * Story C-E point 4: the agent's leaf hops bound to its old key, reissued
   * by their issuers bound to the new one: same parent, target, actions,
   * caveats and window, a new id and status entry. Hops with hops below them
   * stay as they are (the agent signed those children with a key that stays
   * valid for what it signed). A hop whose issuer holds its own key is
   * reported for that issuer's SDK to reissue.
   */
  async reissueHopsForKid(input: HopReissueInput): Promise<HopReissueResult> {
    const reissuedHops: Record<string, string> = {};
    const pendingIssuers: PendingIssuerHop[] = [];
    for (const record of await this.hopsBoundTo(input.did, input.bound)) {
      if ((await this.vcRepo.findActiveChildren(record.vcId)).length > 0) continue;
      const hop = stored<SignedDelegationHop>(record).credential;
      let signer: Signer;
      try {
        signer = await this.signerFor(hop.issuer, input.requestId);
      } catch {
        pendingIssuers.push({ hopId: hop.id, issuer: hop.issuer });
        continue;
      }
      const subject = hop.credentialSubject;
      const fresh = await buildDelegationHop(
        {
          invoker: input.did,
          parentCapability: subject.parentCapability,
          invocationTarget: subject.invocationTarget,
          allowedAction: subject.allowedAction,
          ...(subject.caveats === undefined ? {} : { caveats: subject.caveats }),
          ...(hop.validFrom === undefined ? {} : { validFrom: hop.validFrom }),
          validUntil: hop.validUntil,
          statusEntry: await this.statusEntry(signer.did),
          // A reissue keeps who the chain acts on behalf of and what its issuer is.
          ...(subject.onBehalfOf === undefined ? {} : { onBehalfOf: subject.onBehalfOf }),
          ...(subject.issuerType === undefined ? {} : { issuerType: subject.issuerType }),
        },
        signer,
      );
      await this.store(fresh, input.did, [...subject.allowedAction], record.parentVcId ?? undefined, input.requestId, 'reissued');
      reissuedHops[hop.id] = fresh.id;
    }
    return { reissued: Object.keys(reissuedHops).length, pending: false, reissuedHops, pendingIssuers };
  }

  /**
   * Story C-E point 4: the overlap of `kid` ended, so the hops bound to it
   * that were reissued for the new key expire (revoked through the status
   * lists). A hop with no reissued twin (one that has hops below it, or
   * whose issuer has not reissued it yet) runs to its own `validUntil`.
   */
  async expireHopsForKid(input: KidHopsInput): Promise<string[]> {
    const ended = input.bound?.until;
    if (!ended) return [];
    const bound = await this.hopsBoundTo(input.did, input.bound);
    if (bound.length === 0) return [];
    const later = await this.hopsBoundTo(input.did, { from: ended, until: null });
    const successors = new Set(later.map((record) => grantOf(stored<SignedDelegationHop>(record).credential)));
    const expired: string[] = [];
    for (const record of bound) {
      if (!successors.has(grantOf(stored<SignedDelegationHop>(record).credential))) continue;
      if ((await this.vcRepo.findActiveChildren(record.vcId)).length > 0) continue;
      expired.push(...(await this.revokeHop(record.vcId, input.requestId)));
    }
    return expired;
  }

  /** Story C-E point 5: `kid` is compromised, so every hop bound to it is revoked with every hop below it (L3-C cascade). */
  async revokeHopsForKid(input: KidHopsInput): Promise<string[]> {
    const revoked: string[] = [];
    for (const record of await this.hopsBoundTo(input.did, input.bound)) {
      if (revoked.includes(record.vcId)) continue;
      revoked.push(...(await this.revokeHop(record.vcId, input.requestId)));
    }
    return revoked;
  }

  /** Everything Helix keeps for one agent, in issuance order: its capability attestations and the links given to it. */
  /** One stored credential by id, with its status (revoked, expired or active); undefined when Helix has no copy. */
  async storedCredential<T = Record<string, unknown>>(vcId: string): Promise<StoredCredential<T> | undefined> {
    const record = await this.vcRepo.findByVcId(vcId);
    return record ? stored<T>(record) : undefined;
  }

  async listAgentCredentials(agentDid: string): Promise<AgentCredentials> {
    const records = [...(await this.vcRepo.findMany({ subjectDid: agentDid }))].sort(
      (a, b) => (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0) || a.vcId.localeCompare(b.vcId),
    );
    return {
      agentDid,
      attestations: records
        .filter((record) => record.vcType === CAPABILITY_ATTESTATION_TYPE)
        .map((record) => stored<SignedCapabilityAttestation>(record)),
      hops: records
        .filter((record) => record.vcType === DELEGATION_CREDENTIAL_TYPE)
        .map((record) => stored<SignedDelegationHop>(record)),
    };
  }
}
