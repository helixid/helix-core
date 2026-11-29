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
 * User consent: the first link of an agent's delegation chain is signed by
 * the user's own did:key, on the user's click, for as long as the user
 * chose (Harish, 2026-11-28).
 *
 * 1. `createRequest` (`POST /v1/consent/requests`): the service submits the
 *    unsigned first link it knows how to fill (`invoker` the agent,
 *    `invocationTarget` and `parentCapability` itself, `allowedAction` from
 *    its catalog, `validUntil` the longest it asks for) in a request it
 *    signs, naming its user. A grant that already carries an issuer or a
 *    proof is refused: a service never signs for a user. The answer is the
 *    `authorizationUrl` (the consent page), which the middleware puts in its
 *    signed `needs_authorization` challenge.
 * 2. `openPage` (`GET /consent/:id`): Helix shows exactly that grant, branded
 *    as the service, the durations the user may choose from, and a fresh
 *    page-session token (cookie and form).
 * 3. `approve` (`POST /consent/:id/approve`): only with that page session,
 *    the digest of the grant the page showed, and the duration chosen. Helix
 *    signs ONE grant with the user's pairwise key (UserKeyService), valid
 *    exactly that long, and audits it. It is never renewed: when it ends the
 *    user is asked again. Helix never signs without the click.
 * 4. `result` (`GET /v1/consent/requests/:id`): the signed grant, for the
 *    agent to carry as the first link of its chain when it retries. The
 *    grant is useless without the agent's own key, so its unguessable
 *    request id is enough to read it.
 * 5. `findGrants` (`POST /v1/consent/grants`): the agent, in a request it
 *    signs, reads back the live grants a user gave it at a service: after a
 *    restart nothing has to be kept in a file.
 * 6. `withdrawConsent` (`POST /v1/consent/withdrawals`): the service, in a
 *    request it signs, withdraws on its user's behalf; Helix revokes the
 *    grant (and every link under it) with a revocation signed under the
 *    user's key.
 *
 * Nothing is kept about a consent but the grant itself. The request row
 * lives while it is pending and a short while after, so the agent can read
 * the answer; then it is deleted.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
  ErrorCode,
  HelixError,
  hashJson,
  publicDid,
  type AuditEventInput,
  type AuditTrail,
  type Caveat,
  type DidResolver,
  type SignedDelegationHop,
} from '../../core/index.js';
import type { ConsentDisplay, ConsentRepository, ConsentRequestRow, UnsignedRootGrant, UserKeyRow } from '../../repositories/consent.repository.js';
import type { CredentialService } from '../credentials/credential.service.js';
import type { RevocationService } from '../revocation/revocation.service.js';
import { consentDurationChoices, chosenValidUntil, type ConsentDurationChoice } from './duration.js';
import {
  CONSENT_LOOKUP_TYP,
  CONSENT_REQUEST_TYP,
  CONSENT_WITHDRAWAL_TYP,
  MemoryJtiStore,
  verifySignedRequest,
  type JtiStore,
} from './signed-request.js';
import { isShreddedKeyError, serviceUserRefOf, type UserKeyService } from './user-key.service.js';

export const DEFAULT_CONSENT_REQUEST_TTL_SECONDS = 600;
export const DEFAULT_MAX_CONSENT_WINDOW_SECONDS = 365 * 24 * 60 * 60;
/** The page-session cookie, one per request id. */
export const CONSENT_PAGE_COOKIE = 'helix_consent_session';

/** What a service is, for the page and the check that it is known here. */
export interface ConsentServiceInfo {
  name?: string | undefined;
}

export interface ConsentServiceOptions {
  repo: ConsentRepository;
  userKeys: UserKeyService;
  credentials: Pick<CredentialService, 'issueUserRootHop' | 'chainOf' | 'grantsIssuedBy'>;
  revocations: Pick<RevocationService, 'revoke'>;
  resolveDid: DidResolver;
  /** `<API>`: requests name `<API>/v1/consent/...` as their audience, and the page is `<API>/consent/<id>`. */
  apiBaseUrl: string;
  /** The service when it is known to this deployment, else undefined (its consent requests are refused). */
  serviceOf: (serviceDid: string) => Promise<ConsentServiceInfo | undefined>;
  /**
   * A deployment's own rule on who may ask whose consent for which agent
   * (the hosted build: an account's service may not ask for another
   * account's private agent). Throws to refuse; runs after the service is
   * known and before anything is stored.
   */
  authorizeRequest?: ((input: { serviceDid: string; agentDid: string }) => Promise<void> | void) | undefined;
  /** The scopes the agent is attested for, when this deployment knows it; undefined skips the check (the verifier still intersects). */
  agentScopesOf?: ((agentDid: string) => Promise<readonly string[] | undefined>) | undefined;
  audit?: AuditTrail | undefined;
  jtis?: JtiStore | undefined;
  requestTtlSeconds?: number | undefined;
  maxWindowSeconds?: number | undefined;
  clock?: (() => number) | undefined;
}

export interface CreatedConsentRequest {
  id: string;
  authorizationUrl: string;
  resultUrl: string;
  /** Unix seconds. */
  expiresAt: number;
  status: 'pending';
}

export type ConsentRequestState = 'pending' | 'approved' | 'denied' | 'expired';

export interface ConsentRequestResult {
  id: string;
  status: ConsentRequestState;
  expiresAt: number;
  /** The grant's id, once approved: what a withdrawal names. */
  consentId?: string;
  /** The grant the user signed, once approved. */
  hop?: SignedDelegationHop;
}

export interface ConsentPage {
  request: ConsentRequestRow;
  pageToken: string;
  serviceName: string;
  agentName: string;
  /** How long the user may allow this for, shortest first; the last is the longest the service asks for. */
  durations: ConsentDurationChoice[];
}

export interface ApprovedConsent {
  /** The grant's id. */
  consentId: string;
  hop: SignedDelegationHop;
  returnUrl: string | null;
}

export interface WithdrawnConsent {
  /** The grant withdrawn. */
  consentId: string;
  userDid: string;
  /** Every credential revoked: the grant and each link under it. */
  revoked: string[];
}

/** The reason on the revocation event of a withdrawn grant. */
export const CONSENT_WITHDRAWN_REASON = 'consent_withdrawn';

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex');
const seconds = (date: Date): number => Math.floor(date.getTime() / 1000);

function reportAuditFailure(error: unknown): void {
  console.error('AUDIT_RECORD_FAILED', error instanceof Error ? error.message : String(error));
}

function invalid(message: string): never {
  throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, message, 400);
}

const GRANT_MEMBERS = new Set(['@context', 'type', 'validUntil', 'validFrom', 'credentialSubject']);
const SUBJECT_MEMBERS = new Set(['invoker', 'parentCapability', 'invocationTarget', 'allowedAction', 'caveats']);

/**
 * The unsigned root DelegationCredential a service submits, read and
 * checked. Helix sets `id`, `issuer`, `credentialStatus` and the proof: a
 * grant carrying any of them, or any other member, is refused.
 */
export function readUnsignedGrant(value: unknown, now: number, maxWindowSeconds: number): UnsignedRootGrant {
  if (!isRecord(value)) invalid('grant must be the unsigned root DelegationCredential');
  for (const signed of ['issuer', 'proof', 'id', 'credentialStatus']) {
    if (Object.hasOwn(value, signed)) invalid(`grant must be unsigned: Helix sets ${signed} when the user approves (a service never signs a root for a user)`);
  }
  const foreign = Object.keys(value).filter((member) => !GRANT_MEMBERS.has(member));
  if (foreign.length > 0) invalid(`grant carries unknown members: ${foreign.join(', ')}`);
  const subject = value['credentialSubject'];
  if (!isRecord(subject)) invalid('grant.credentialSubject is required');
  if (Object.hasOwn(subject, 'id')) invalid('grant must be unsigned: Helix sets credentialSubject.id');
  const foreignSubject = Object.keys(subject).filter((member) => !SUBJECT_MEMBERS.has(member));
  if (foreignSubject.length > 0) invalid(`grant.credentialSubject carries unknown members: ${foreignSubject.join(', ')}`);
  const { invoker, invocationTarget, parentCapability, allowedAction, caveats } = subject;
  if (typeof invoker !== 'string' || !invoker.startsWith('did:')) invalid('grant.credentialSubject.invoker must be the agent DID');
  if (typeof invocationTarget !== 'string' || !invocationTarget.startsWith('did:')) invalid('grant.credentialSubject.invocationTarget must be the service DID');
  if (parentCapability !== invocationTarget) invalid('a root grant names the resource as its own parentCapability');
  if (invoker === invocationTarget) invalid('a service cannot be granted to itself');
  if (
    !Array.isArray(allowedAction) ||
    allowedAction.length === 0 ||
    allowedAction.some((action) => typeof action !== 'string' || action === '' || action.length > 200) ||
    new Set(allowedAction).size !== allowedAction.length
  ) {
    invalid('grant.credentialSubject.allowedAction must be a non-empty array of distinct scopes');
  }
  if (caveats !== undefined && (!Array.isArray(caveats) || caveats.some((caveat) => !isRecord(caveat) || typeof caveat['type'] !== 'string'))) {
    invalid('grant.credentialSubject.caveats must be an array of typed caveats');
  }
  const validUntil = typeof value['validUntil'] === 'string' ? Date.parse(value['validUntil']) : Number.NaN;
  if (Number.isNaN(validUntil)) invalid('grant.validUntil (the longest the user may allow) must be a date-time');
  if (validUntil <= now) invalid('grant.validUntil is in the past');
  if (validUntil - now > maxWindowSeconds * 1000) invalid(`a grant may last at most ${maxWindowSeconds} s`);
  return {
    invoker,
    invocationTarget,
    parentCapability: invocationTarget,
    allowedAction: [...(allowedAction as string[])],
    ...(caveats === undefined ? {} : { caveats: (caveats as Array<Record<string, unknown>>).map((caveat) => ({ ...caveat })) }),
    validUntil: new Date(validUntil).toISOString(),
  };
}

function readDisplay(value: unknown): ConsentDisplay | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) invalid('display must be an object');
  const display: ConsentDisplay = {};
  for (const member of ['serviceName', 'agentName'] as const) {
    const text = value[member];
    if (text === undefined) continue;
    if (typeof text !== 'string' || text.length === 0 || text.length > 120) invalid(`display.${member} must be a short string`);
    display[member] = text;
  }
  if (value['logoUrl'] !== undefined) {
    const logo = value['logoUrl'];
    if (typeof logo !== 'string' || !/^https:\/\//.test(logo) || logo.length > 2048) invalid('display.logoUrl must be an https URL');
    display.logoUrl = logo;
  }
  return Object.keys(display).length === 0 ? null : display;
}

function readReturnUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length > 2048) invalid('returnUrl must be a URL');
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return invalid('returnUrl must be a URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') invalid('returnUrl must be http(s)');
  return url.toString();
}

export class ConsentService {
  readonly #options: ConsentServiceOptions;
  readonly #clock: () => number;
  readonly #jtis: JtiStore;
  readonly #requestTtlSeconds: number;
  readonly #maxWindowSeconds: number;

  constructor(options: ConsentServiceOptions) {
    this.#options = options;
    this.#clock = options.clock ?? Date.now;
    this.#jtis = options.jtis ?? new MemoryJtiStore(this.#clock);
    this.#requestTtlSeconds = options.requestTtlSeconds ?? DEFAULT_CONSENT_REQUEST_TTL_SECONDS;
    this.#maxWindowSeconds = options.maxWindowSeconds ?? DEFAULT_MAX_CONSENT_WINDOW_SECONDS;
  }

  get audiences(): { requests: string; grants: string; withdrawals: string } {
    const base = this.#options.apiBaseUrl;
    return { requests: `${base}/v1/consent/requests`, grants: `${base}/v1/consent/grants`, withdrawals: `${base}/v1/consent/withdrawals` };
  }

  pageUrl(id: string): string {
    return `${this.#options.apiBaseUrl}/consent/${encodeURIComponent(id)}`;
  }

  #audit(input: AuditEventInput): void {
    if (this.#options.audit === undefined) return;
    try {
      this.#options.audit.record(input).catch(reportAuditFailure);
    } catch (error) {
      reportAuditFailure(error);
    }
  }

  #verify(jws: unknown, typ: string, audience: string): ReturnType<typeof verifySignedRequest> {
    return verifySignedRequest(jws, { typ, audience, resolveDid: this.#options.resolveDid, jtis: this.#jtis, clock: this.#clock });
  }

  /** `POST /v1/consent/requests`: a service's signed request carrying the unsigned root grant for one of its users. */
  async createRequest(jws: unknown, requestId: string): Promise<CreatedConsentRequest> {
    const claims = await this.#verify(jws, CONSENT_REQUEST_TYP, this.audiences.requests);
    const now = this.#clock();
    const grant = readUnsignedGrant(claims['grant'], now, this.#maxWindowSeconds);
    if (grant.invocationTarget !== claims.iss) {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'a service asks consent for itself: invocationTarget must be the signing service', 403);
    }
    const userId = claims['serviceUserId'];
    if (typeof userId !== 'string' || userId.length === 0 || userId.length > 256) invalid('serviceUserId must name the service user (1 to 256 characters)');
    const display = readDisplay(claims['display']);
    const returnUrl = readReturnUrl(claims['returnUrl']);
    const service = await this.#options.serviceOf(claims.iss);
    if (service === undefined) {
      throw new HelixError(ErrorCode.CONSENT_SERVICE_UNKNOWN, `${claims.iss} is not a service known to this deployment`, 403);
    }
    await this.#options.authorizeRequest?.({ serviceDid: claims.iss, agentDid: grant.invoker });
    const attested = await this.#options.agentScopesOf?.(grant.invoker);
    if (attested !== undefined) {
      const held = new Set(attested);
      const notHeld = grant.allowedAction.filter((scope) => !held.has(scope));
      if (notHeld.length > 0) {
        throw new HelixError(ErrorCode.CONSENT_GRANT_SCOPE_NOT_ALLOWED, `the agent is not attested for: ${notHeld.join(', ')}`, 403);
      }
    }
    // A request is kept while it is pending and one more lifetime after, for the agent to read the answer.
    await this.#options.repo.deleteRequestsExpiredBefore(new Date(now - this.#requestTtlSeconds * 1000));
    const id = randomBytes(16).toString('base64url');
    const expiresAt = new Date(now + this.#requestTtlSeconds * 1000);
    await this.#options.repo.createRequest({
      id,
      serviceDid: claims.iss,
      serviceUserRef: serviceUserRefOf(claims.iss, userId as string),
      agentDid: grant.invoker,
      grant,
      grantDigest: hashJson(grant),
      windowUntil: new Date(grant.validUntil),
      hopLifetimeSeconds: null,
      display: display ?? (service.name === undefined ? null : { serviceName: service.name }),
      returnUrl,
      expiresAt,
    });
    this.#audit({
      eventType: 'consent.requested',
      action: { category: 'consent', name: 'requested' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(claims.iss),
      resource: publicDid(grant.invoker),
      details: { family: 'consent', phase: 'requested', consentRef: id },
    });
    return { id, authorizationUrl: this.pageUrl(id), resultUrl: `${this.audiences.requests}/${id}`, expiresAt: seconds(expiresAt), status: 'pending' };
  }

  async #pending(id: string): Promise<ConsentRequestRow> {
    const request = await this.#options.repo.findRequest(id);
    if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
    if (request.status !== 'pending' || request.expiresAt.getTime() <= this.#clock()) {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, `This consent request is ${request.status === 'pending' ? 'expired' : request.status}`, 410);
    }
    return request;
  }

  /** `GET /consent/:id`: the grant as the page shows it, with a fresh page-session token (the previous one stops working). */
  async openPage(id: string): Promise<ConsentPage> {
    const request = await this.#pending(id);
    const pageToken = randomBytes(32).toString('base64url');
    const opened = await this.#options.repo.transitionRequest(id, 'pending', { pageTokenHash: sha256(pageToken) });
    if (!opened) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
    return {
      request: opened,
      pageToken,
      serviceName: request.display?.serviceName ?? (await this.#options.serviceOf(request.serviceDid))?.name ?? request.serviceDid,
      agentName: request.display?.agentName ?? request.agentDid,
      durations: consentDurationChoices(this.#clock(), request.windowUntil.getTime()),
    };
  }

  /** The request, checked against the page session the click carries: the cookie and the form both hold its token. */
  async #clicked(id: string, session: { cookieToken: unknown; formToken: unknown }): Promise<ConsentRequestRow> {
    const request = await this.#pending(id);
    const { cookieToken, formToken } = session;
    if (
      typeof cookieToken !== 'string' ||
      cookieToken !== formToken ||
      request.pageTokenHash === null ||
      sha256(cookieToken) !== request.pageTokenHash
    ) {
      throw new HelixError(ErrorCode.CONSENT_PAGE_SESSION_INVALID, 'Approval needs the consent page session: open the page and click there', 403);
    }
    return request;
  }

  /** Signs the grant with the user's key of this cycle, starting a new cycle if the job shredded the key meanwhile. */
  async #signGrant(request: ConsentRequestRow, validUntil: number, requestId: string): Promise<SignedDelegationHop> {
    const { grant } = request;
    const input = {
      invoker: grant.invoker,
      invocationTarget: grant.invocationTarget,
      allowedAction: grant.allowedAction,
      ...(grant.caveats === undefined ? {} : { caveats: grant.caveats as Caveat[] }),
      validUntil: new Date(validUntil).toISOString(),
    };
    for (let attempt = 0; ; attempt += 1) {
      const key = await this.#options.userKeys.keyFor(request.serviceDid, request.serviceUserRef);
      try {
        return await this.#options.credentials.issueUserRootHop(this.#options.userKeys.signerOf(key), input, requestId);
      } catch (error) {
        if (attempt > 0 || !isShreddedKeyError(error)) throw error;
      }
    }
  }

  /**
   * `POST /consent/:id/approve`, the click: the page session and the digest
   * of the grant the page showed must match the request as stored (and the
   * stored grant must still hash to it), and the form names how long. Then,
   * and only then, the user's key signs one grant valid exactly that long.
   */
  async approve(
    id: string,
    click: { cookieToken: unknown; formToken: unknown; grantDigest: unknown; duration: unknown },
    requestId: string,
  ): Promise<ApprovedConsent> {
    const request = await this.#clicked(id, click);
    if (click.grantDigest !== request.grantDigest || hashJson(request.grant) !== request.grantDigest) {
      throw new HelixError(ErrorCode.CONSENT_GRANT_ALTERED, 'The grant changed after the consent page showed it; nothing was signed', 409);
    }
    const validUntil = chosenValidUntil(click.duration, this.#clock(), request.windowUntil.getTime());
    if (validUntil === undefined) {
      throw new HelixError(ErrorCode.CONSENT_DURATION_INVALID, 'Choose how long to allow this for; nothing was signed', 400);
    }
    const claimed = await this.#options.repo.transitionRequest(id, 'pending', { status: 'approved', decidedAt: new Date(this.#clock()), pageTokenHash: null });
    if (!claimed) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
    let hop: SignedDelegationHop;
    try {
      hop = await this.#signGrant(request, validUntil, requestId);
    } catch (error) {
      await this.#options.repo.transitionRequest(id, 'approved', { status: 'pending', decidedAt: null });
      throw error;
    }
    // The request row names the grant it led to (its `consentId` column), for `result`; nothing else is recorded.
    await this.#options.repo.transitionRequest(id, 'approved', { consentId: hop.id });
    this.#audit({
      eventType: 'consent.approved',
      action: { category: 'consent', name: 'user-signed' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(hop.issuer),
      responsibleParty: publicDid(hop.issuer),
      resource: publicDid(request.serviceDid),
      authorization: { source: 'delegation', decision: 'allowed', delegationRef: hop.id },
      details: { family: 'consent', phase: 'approved', consentRef: id },
    });
    return { consentId: hop.id, hop, returnUrl: request.returnUrl };
  }

  /** `POST /consent/:id/deny`: the user declined on the page; nothing is signed. */
  async deny(id: string, click: { cookieToken: unknown; formToken: unknown }, requestId: string): Promise<{ returnUrl: string | null }> {
    const request = await this.#clicked(id, click);
    const denied = await this.#options.repo.transitionRequest(id, 'pending', { status: 'denied', decidedAt: new Date(this.#clock()), pageTokenHash: null });
    if (!denied) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
    this.#audit({
      eventType: 'consent.denied',
      action: { category: 'consent', name: 'denied' },
      outcome: 'denied',
      correlationId: requestId,
      resource: publicDid(request.serviceDid),
      details: { family: 'consent', phase: 'denied', consentRef: id },
    });
    return { returnUrl: request.returnUrl };
  }

  /** `GET /v1/consent/requests/:id`: where the request stands, and once approved the grant the user signed. */
  async result(id: string): Promise<ConsentRequestResult> {
    const request = await this.#options.repo.findRequest(id);
    if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
    const expired = request.status === 'pending' && request.expiresAt.getTime() <= this.#clock();
    const base: ConsentRequestResult = { id, status: expired ? 'expired' : request.status, expiresAt: seconds(request.expiresAt) };
    // Approved but not signed yet (the click is still signing): pending until the grant exists.
    if (request.status !== 'approved' || request.consentId === null) return base.status === 'approved' ? { ...base, status: 'pending' } : base;
    const [hop] = await this.#options.credentials.chainOf(request.consentId);
    return { ...base, consentId: request.consentId, ...(hop === undefined ? {} : { hop }) };
  }

  /** The live grants the user of (service, user ref) gave `agentDid`, newest first. */
  async #liveGrants(serviceDid: string, serviceUserRef: string, agentDid: string): Promise<SignedDelegationHop[]> {
    const key = await this.#options.repo.findLiveUserKey(serviceDid, serviceUserRef);
    if (!key) return [];
    const now = this.#clock();
    return (await this.#options.credentials.grantsIssuedBy(key.did, agentDid))
      .filter((grant) => grant.revokedAt === null && Date.parse(grant.credential.validUntil) > now && grant.credential.credentialSubject.invocationTarget === serviceDid)
      .map((grant) => grant.credential)
      .reverse();
  }

  /**
   * `POST /v1/consent/grants`: the agent (in a request it signs) reads back
   * the grants a user gave it at a service that are still live, newest
   * first. It names the user either by the consent request a service just
   * handed it (`requestId`: the grants that already cover what that request
   * asks), or by `serviceDid` and the service's own id for the user
   * (`serviceUserId`). Only grants given to the signing agent are returned.
   */
  async findGrants(jws: unknown): Promise<{ grants: SignedDelegationHop[] }> {
    const claims = await this.#verify(jws, CONSENT_LOOKUP_TYP, this.audiences.grants);
    const { requestId, serviceDid, serviceUserId } = claims;
    if (requestId !== undefined) {
      if (typeof requestId !== 'string' || requestId.length === 0) invalid('requestId must name a consent request');
      const request = await this.#options.repo.findRequest(requestId);
      if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
      if (request.agentDid !== claims.iss) {
        throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'Only the agent a consent request names may read its grants', 403);
      }
      const asked = request.grant.allowedAction;
      const grants = await this.#liveGrants(request.serviceDid, request.serviceUserRef, claims.iss);
      return { grants: grants.filter((grant) => asked.every((scope) => grant.credentialSubject.allowedAction.includes(scope))) };
    }
    if (typeof serviceDid !== 'string' || !serviceDid.startsWith('did:')) invalid('serviceDid must be the service DID (or name a requestId)');
    if (typeof serviceUserId !== 'string' || serviceUserId.length === 0 || serviceUserId.length > 256) invalid('serviceUserId must name the service user (1 to 256 characters)');
    return { grants: await this.#liveGrants(serviceDid, serviceUserRefOf(serviceDid, serviceUserId), claims.iss) };
  }

  /** The user key that signed the grant `id`, when `id` is a first link a user of this deployment signed. */
  async #grantKey(id: unknown): Promise<{ id: string; key: UserKeyRow }> {
    if (typeof id !== 'string' || id.length === 0) invalid('consentId is required');
    const chain = await this.#options.credentials.chainOf(id);
    const key = chain.length === 1 ? await this.#options.repo.findUserKey(chain[0]!.issuer) : null;
    if (!key) throw new HelixError(ErrorCode.CONSENT_NOT_FOUND, 'Consent not found', 404);
    return { id, key };
  }

  /**
   * `POST /v1/consent/withdrawals`: the service withdraws its user's consent
   * (the user withdrew in the service's settings). The grant is revoked by a
   * request signed under the user's key, and every link under it with it.
   * The service cannot revoke in the user's name any other way.
   */
  async withdrawConsent(jws: unknown, requestId: string): Promise<WithdrawnConsent> {
    const claims = await this.#verify(jws, CONSENT_WITHDRAWAL_TYP, this.audiences.withdrawals);
    const grant = await this.#grantKey(claims['consentId']);
    if (claims.iss !== grant.key.serviceDid) {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'Only the service the consent was given at may withdraw it', 403);
    }
    const withdrawn = await this.#withdraw(grant, requestId);
    if (withdrawn === null) throw new HelixError(ErrorCode.CONSENT_WITHDRAWN, 'This consent is already withdrawn', 409);
    return withdrawn;
  }

  /**
   * A withdrawal the host decided, with no request from the service: e.g. an
   * agent's owner removes what a user allowed it. Same effect as the
   * service's withdrawal. Null when it is already withdrawn.
   */
  async withdrawConsentById(consentId: string, requestId: string): Promise<WithdrawnConsent | null> {
    return this.#withdraw(await this.#grantKey(consentId), requestId);
  }

  async #withdraw(grant: { id: string; key: UserKeyRow }, requestId: string): Promise<WithdrawnConsent | null> {
    const { id, key } = grant;
    // A shredded key signed nothing that is still valid: there is nothing left to revoke under it.
    if (key.shreddedAt !== null) throw new HelixError(ErrorCode.USER_KEY_NOT_SIGNABLE, 'The user key of this consent is gone', 409);
    try {
      const outcome = await this.#options.revocations.revoke(id, this.#options.userKeys.signerOf(key), requestId, CONSENT_WITHDRAWN_REASON);
      return { consentId: id, userDid: key.did, revoked: outcome.revoked };
    } catch (error) {
      if (error instanceof HelixError && error.code === ErrorCode.VC_ALREADY_REVOKED) return null;
      throw error;
    }
  }
}
