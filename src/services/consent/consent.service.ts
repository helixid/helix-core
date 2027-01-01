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
 * 2. `openPage` (`GET /consent/:id`): the page opens only with a consent
 *    pass the request's service signed for that request and that request's
 *    user, after logging the user in with its own login (Helix runs no
 *    end-user login), or with the page session such a pass started. Helix
 *    then shows exactly that grant, branded as the service, the durations the
 *    user may choose from, and a fresh page-session token (cookie and form).
 *    Without either, the page says to start at the service.
 * 3. `approve` (`POST /consent/:id/approve`): only with that page session,
 *    the digest of the grant the page showed, and the duration chosen. Helix
 *    signs ONE grant with the user's pairwise key (UserKeyService), valid
 *    exactly that long, and audits it. It is never renewed: when it ends the
 *    user is asked again. Helix never signs without the click.
 * 4. `result` (`GET /v1/consent/requests/:id`): the signed grant, for the
 *    agent to carry as the first link of its chain when it retries. The
 *    grant is useless without the agent's own key, so its unguessable
 *    request id is enough to read it.
 * 5. `findGrants` (`POST /v1/consent/grants`): the live grants, read back in
 *    a request the reader signs. An agent reads the grants given to it (so
 *    after a restart nothing has to be kept in a file); a service reads the
 *    grants one of its users gave at it. Nobody reads anyone else's.
 * 6. `withdrawConsent` (`POST /v1/consent/withdrawals`): the service, or the
 *    agent the grant was given to (the user said so in chat), in a request
 *    it signs, withdraws on the user's behalf; Helix revokes the grant (and
 *    every link under it) with a revocation signed under the user's key. A
 *    host may do the same for the account that owns that agent
 *    (`withdrawConsentById`).
 *
 * A request row is never deleted: its status says what became of it
 * (pending, approved, denied, expired). The grant itself is a credential
 * like any other.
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
  CONSENT_PASS_MAX_SECONDS,
  CONSENT_PASS_TYP,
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
  credentials: Pick<CredentialService, 'issueUserRootHop' | 'chainOf' | 'grantsIssuedBy' | 'grantsGivenTo'>;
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
  /** The agent's registered name, for the page when the service sends none; undefined falls back to its DID. */
  agentNameOf?: ((agentDid: string) => Promise<string | undefined>) | undefined;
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
  /**
   * `pending` until the user decides on the page; `approved` at once when the
   * service asked to reuse a live grant and this user already gave this agent
   * one that covers the request (`consentId` names it).
   */
  status: 'pending' | 'approved';
  consentId?: string;
}

export type ConsentRequestState = 'pending' | 'approved' | 'denied' | 'expired';

/** A consent request Helix makes for an OAuth client (`createHostedRequest`). */
export interface HostedConsentRequestInput {
  serviceDid: string;
  /** The service's own id for its user, from the login assertion; only its hash is kept. */
  serviceUserId: string;
  agentDid: string;
  scopes: readonly string[];
  /** The longest the user may allow. */
  validUntil: Date;
  /** Branding from the provider's resource registration. */
  display: { serviceName: string; logoUrl?: string | undefined };
  /** The OAuth client, shown as unverified, and the host the browser returns to. */
  client: { name: string; redirectHost: string };
  /** Where the page sends the browser once the user decides. */
  returnUrl: string;
  /** Answer at once with a live grant that covers the request; default true. */
  reuseLiveGrant?: boolean | undefined;
}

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

/** How a browser asks for the consent page: the service's pass, or the page session a pass started. */
export interface ConsentPageAccess {
  /** The `pass` the service put in the link (a `helix-consent-pass+jwt`). */
  pass?: unknown;
  /** The page-session cookie this browser holds for the request. */
  cookieToken?: unknown;
}

/**
 * What `GET /consent/:id` shows: the page (`started` when a pass just began
 * its session, so the route sets the cookie and drops the pass from the
 * address), or where to start instead.
 */
export type ConsentPageOpening =
  | ({ kind: 'page'; started: boolean } & ConsentPage)
  | { kind: 'start-at-service'; serviceName: string; returnUrl: string | null };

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

/** The agent's label for a person, as Helix keeps it: salted with the agent's DID, so equal labels at two agents differ. */
const agentLabelHash = (agentDid: string, label: string): string => sha256(`${agentDid}\u0000${label}`);

function checkAgentLabel(name: 'appUserId' | 'forUser', value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256) invalid(`${name} must be your app's own id for the person (1 to 256 characters)`);
  return value as string;
}

/**
 * The agent's own id for the person it acts for, from a signed request:
 * `appUserId`, or `forUser`, its deprecated older name. Both may be given
 * only with the same value.
 */
function readAgentLabel(claims: Record<string, unknown>): string | undefined {
  const appUserId = claims['appUserId'] === undefined ? undefined : checkAgentLabel('appUserId', claims['appUserId']);
  const forUser = claims['forUser'] === undefined ? undefined : checkAgentLabel('forUser', claims['forUser']);
  if (appUserId !== undefined && forUser !== undefined && appUserId !== forUser) invalid('appUserId and forUser (its deprecated older name) differ: send appUserId only');
  return appUserId ?? forUser;
}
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

/** The scopes of a request or a grant as one audit reference, in the order given. */
const scopeReference = (scopes: readonly string[]): string => scopes.join(' ');

/**
 * The scopes the user left ticked: the form's `scope` values, each one of
 * those asked for. Undefined when none is ticked or one was never asked for.
 * A form without the field at all (an older page) means all of them.
 */
export function chosenScopes(chosen: unknown, asked: readonly string[]): string[] | undefined {
  if (chosen === undefined) return [...asked];
  const ticked = Array.isArray(chosen) ? chosen : [chosen];
  if (ticked.length === 0 || ticked.some((scope) => typeof scope !== 'string' || !asked.includes(scope))) return undefined;
  // In the order asked, each once.
  return asked.filter((scope) => ticked.includes(scope));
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

  get audiences(): { requests: string; grants: string; withdrawals: string; challenges: string } {
    const base = this.#options.apiBaseUrl;
    return {
      requests: `${base}/v1/consent/requests`,
      grants: `${base}/v1/consent/grants`,
      withdrawals: `${base}/v1/consent/withdrawals`,
      challenges: `${base}/v1/consent/challenges`,
    };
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
    const grant = readUnsignedGrant(claims['grant'], this.#clock(), this.#maxWindowSeconds);
    if (grant.invocationTarget !== claims.iss) {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'a service asks consent for itself: invocationTarget must be the signing service', 403);
    }
    const userId = claims['serviceUserId'];
    if (typeof userId !== 'string' || userId.length === 0 || userId.length > 256) invalid('serviceUserId must name the service user (1 to 256 characters)');
    const display = readDisplay(claims['display']);
    const returnUrl = readReturnUrl(claims['returnUrl']);
    const challengeRef = claims['challengeRef'];
    if (challengeRef !== undefined && (typeof challengeRef !== 'string' || challengeRef.length < 16 || challengeRef.length > 200)) {
      invalid("challengeRef must be the challenge's start reference (16 to 200 characters)");
    }
    const reuseLiveGrant = claims['reuseLiveGrant'];
    if (reuseLiveGrant !== undefined && typeof reuseLiveGrant !== 'boolean') invalid('reuseLiveGrant must be true or false');
    return this.#create(
      {
        serviceDid: claims.iss,
        serviceUserId: userId as string,
        grant,
        display,
        returnUrl,
        challengeRef: challengeRef as string | undefined,
        reuseLiveGrant: reuseLiveGrant === true,
      },
      requestId,
    );
  }

  /**
   * A consent request Helix makes itself, for the OAuth authorization server:
   * the provider's login assertion already authenticated the service, so
   * there is no signed request, but every other check of `createRequest`
   * applies. A live grant that covers it answers it at once. The page then
   * opens through {@link startHostedPage}, not a consent pass.
   */
  async createHostedRequest(input: HostedConsentRequestInput, requestId: string): Promise<CreatedConsentRequest> {
    const grant = readUnsignedGrant(
      {
        validUntil: input.validUntil.toISOString(),
        credentialSubject: { invoker: input.agentDid, invocationTarget: input.serviceDid, parentCapability: input.serviceDid, allowedAction: [...input.scopes] },
      },
      this.#clock(),
      this.#maxWindowSeconds,
    );
    if (input.serviceUserId.length === 0 || input.serviceUserId.length > 256) invalid('serviceUserId must name the service user (1 to 256 characters)');
    const client = input.client;
    if (client.name.length === 0 || client.redirectHost.length === 0) invalid('the client needs a name and a redirect host');
    const display: ConsentDisplay = {
      serviceName: input.display.serviceName.slice(0, 120),
      ...(input.display.logoUrl === undefined ? {} : { logoUrl: input.display.logoUrl }),
      agentName: client.name.slice(0, 120),
      client: { name: client.name.slice(0, 120), redirectHost: client.redirectHost.slice(0, 255), verified: false },
    };
    // The same rules as a service's own display (lengths, an https logo).
    readDisplay({ serviceName: display.serviceName, agentName: display.agentName, logoUrl: display.logoUrl });
    return this.#create(
      {
        serviceDid: input.serviceDid,
        serviceUserId: input.serviceUserId,
        grant,
        display,
        returnUrl: readReturnUrl(input.returnUrl),
        challengeRef: undefined,
        reuseLiveGrant: input.reuseLiveGrant ?? true,
      },
      requestId,
    );
  }

  /**
   * Starts the page session of a request Helix made for an OAuth client (the
   * browser that just came back from the provider's login holds it): the
   * route sets the cookie and sends the browser to the page. Any other
   * request opens only with its service's consent pass.
   */
  async startHostedPage(id: string): Promise<{ pageToken: string; pageUrl: string }> {
    const request = await this.#pending(id);
    if (request.display?.client === undefined) {
      throw new HelixError(ErrorCode.CONSENT_PASS_INVALID, 'This consent page opens only from the service', 403);
    }
    const pageToken = randomBytes(32).toString('base64url');
    const opened = await this.#options.repo.transitionRequest(id, 'pending', { pageTokenHash: sha256(pageToken) });
    if (!opened) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
    return { pageToken, pageUrl: this.pageUrl(id) };
  }

  async #create(
    input: {
      serviceDid: string;
      serviceUserId: string;
      grant: UnsignedRootGrant;
      display: ConsentDisplay | null;
      returnUrl: string | null;
      challengeRef: string | undefined;
      reuseLiveGrant: boolean;
    },
    requestId: string,
  ): Promise<CreatedConsentRequest> {
    const { grant, display, returnUrl, challengeRef } = input;
    const serviceDid = input.serviceDid;
    const now = this.#clock();
    const service = await this.#options.serviceOf(serviceDid);
    if (service === undefined) {
      throw new HelixError(ErrorCode.CONSENT_SERVICE_UNKNOWN, `${serviceDid} is not a service known to this deployment`, 403);
    }
    await this.#options.authorizeRequest?.({ serviceDid, agentDid: grant.invoker });
    const attested = await this.#options.agentScopesOf?.(grant.invoker);
    if (attested !== undefined) {
      const held = new Set(attested);
      const notHeld = grant.allowedAction.filter((scope) => !held.has(scope));
      if (notHeld.length > 0) {
        throw new HelixError(ErrorCode.CONSENT_GRANT_SCOPE_NOT_ALLOWED, `the agent is not attested for: ${notHeld.join(', ')}`, 403);
      }
    }
    // Requests nobody answered in time say so; no row is ever deleted.
    await this.#options.repo.expireRequests(new Date(now));
    const id = randomBytes(16).toString('base64url');
    const expiresAt = new Date(now + this.#requestTtlSeconds * 1000);
    const serviceUserRef = serviceUserRefOf(serviceDid, input.serviceUserId);
    await this.#options.repo.createRequest({
      id,
      serviceDid,
      serviceUserRef,
      agentDid: grant.invoker,
      grant,
      grantDigest: hashJson(grant),
      windowUntil: new Date(grant.validUntil),
      hopLifetimeSeconds: null,
      display: display ?? (service.name === undefined ? null : { serviceName: service.name }),
      returnUrl,
      expiresAt,
      challengeRefHash: challengeRef === undefined ? null : sha256(challengeRef),
    });
    this.#audit({
      eventType: 'consent.requested',
      action: { category: 'consent', name: 'requested' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(serviceDid),
      resource: publicDid(grant.invoker),
      details: { family: 'consent', phase: 'requested', consentRef: id },
    });
    const created = { id, authorizationUrl: this.pageUrl(id), resultUrl: `${this.audiences.requests}/${id}`, expiresAt: seconds(expiresAt) };
    if (input.reuseLiveGrant) {
      // The user the service just logged in already gave this agent a live grant that covers the request:
      // the request is answered with it, and no second Allow is asked for.
      const covering = (await this.#userGrants(serviceDid, serviceUserRef, grant.invoker)).find((given) =>
        grant.allowedAction.every((scope) => given.credentialSubject.allowedAction.includes(scope)),
      );
      if (covering !== undefined && (await this.#options.repo.transitionRequest(id, 'pending', { status: 'approved', decidedAt: new Date(now), consentId: covering.id }))) {
        this.#audit({
          eventType: 'consent.approved',
          action: { category: 'consent', name: 'reused-grant' },
          outcome: 'succeeded',
          correlationId: requestId,
          actor: publicDid(serviceDid),
          responsibleParty: publicDid(covering.issuer),
          resource: publicDid(serviceDid),
          authorization: { source: 'delegation', decision: 'allowed', delegationRef: covering.id, scopeId: scopeReference(covering.credentialSubject.allowedAction) },
          details: { family: 'consent', phase: 'approved', consentRef: id },
        });
        return { ...created, status: 'approved', consentId: covering.id };
      }
    }
    return { ...created, status: 'pending' };
  }

  /**
   * `POST /v1/consent/challenges`: the agent asks, in a request it signs,
   * about the consent request a service made for the challenge it was given
   * (named by the challenge's start reference). The answer is that request's
   * state, as `result` gives it: pending, approved with the grant, denied or
   * expired. Not found until the user has logged in at the service and the
   * service asked Helix; only the agent the request names may read it.
   *
   * With `appUserId`, the agent's own id for the person it acts for
   * (`forUser`, its deprecated older name, is still read), an approved
   * request is filed under it (once; a salted hash): after a restart the
   * agent reads its live grants back by that id (`findGrants`).
   */
  async findChallengeRequest(jws: unknown): Promise<ConsentRequestResult> {
    const claims = await this.#verify(jws, CONSENT_LOOKUP_TYP, this.audiences.challenges);
    const { serviceDid, challengeRef } = claims;
    if (typeof serviceDid !== 'string' || !serviceDid.startsWith('did:')) invalid('serviceDid must be the service DID');
    if (typeof challengeRef !== 'string' || challengeRef.length < 16 || challengeRef.length > 200) invalid("challengeRef must be the challenge's start reference");
    const label = readAgentLabel(claims);
    const request = await this.#options.repo.findRequestByChallenge(serviceDid as string, claims.iss, sha256(challengeRef as string));
    if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'No consent request for this challenge yet', 404);
    const result = await this.result(request.id);
    if (label !== undefined && result.status === 'approved') await this.#options.repo.fileAgentLabel(request.id, agentLabelHash(claims.iss, label));
    return result;
  }

  async #pending(id: string): Promise<ConsentRequestRow> {
    const request = await this.#options.repo.findRequest(id);
    if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
    const late = request.status === 'pending' && request.expiresAt.getTime() <= this.#clock();
    if (late) await this.#options.repo.transitionRequest(id, 'pending', { status: 'expired', pageTokenHash: null });
    if (late || request.status !== 'pending') {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, `This consent request is ${late ? 'expired' : request.status}`, 410);
    }
    return request;
  }

  /**
   * `GET /consent/:id`. With a valid pass: a fresh page session (the previous
   * one stops working). With the page session's cookie and no pass: the same
   * page again (a reload). Otherwise: where to start (the service), since only
   * the service knows who its user is.
   */
  async openPage(id: string, access: ConsentPageAccess = {}): Promise<ConsentPageOpening> {
    const request = await this.#pending(id);
    const serviceName = request.display?.serviceName ?? (await this.#options.serviceOf(request.serviceDid))?.name ?? request.serviceDid;
    const page = async (row: ConsentRequestRow, pageToken: string, started: boolean): Promise<ConsentPageOpening> => ({
      kind: 'page',
      started,
      request: row,
      pageToken,
      serviceName,
      agentName: request.display?.agentName ?? (await this.#options.agentNameOf?.(request.agentDid)) ?? request.agentDid,
      durations: consentDurationChoices(this.#clock(), request.windowUntil.getTime()),
    });
    if (access.pass !== undefined && access.pass !== '') {
      await this.#checkPass(request, access.pass);
      const pageToken = randomBytes(32).toString('base64url');
      const opened = await this.#options.repo.transitionRequest(id, 'pending', { pageTokenHash: sha256(pageToken) });
      if (!opened) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
      return page(opened, pageToken, true);
    }
    const { cookieToken } = access;
    if (typeof cookieToken === 'string' && request.pageTokenHash !== null && sha256(cookieToken) === request.pageTokenHash) {
      return page(request, cookieToken, false);
    }
    return { kind: 'start-at-service', serviceName, returnUrl: request.returnUrl };
  }

  /**
   * A consent pass: signed by the request's service (its DID's key), for this
   * page, this request and this request's user, short-lived, used once.
   */
  async #checkPass(request: ConsentRequestRow, pass: unknown): Promise<void> {
    const refuse = (why: string): never => {
      throw new HelixError(ErrorCode.CONSENT_PASS_INVALID, `The link to this consent page is not valid (${why}); start again at the service`, 403);
    };
    let claims: Awaited<ReturnType<typeof verifySignedRequest>>;
    try {
      claims = await this.#verify(pass, CONSENT_PASS_TYP, this.pageUrl(request.id));
    } catch (error) {
      if (error instanceof HelixError) refuse(error.message);
      throw error;
    }
    if (claims.iss !== request.serviceDid) refuse('signed by another service');
    if (claims['consentRequestId'] !== request.id) refuse('for another consent request');
    const exp = claims['exp'];
    if (typeof exp !== 'number' || !Number.isInteger(exp)) refuse('no expiry');
    if ((exp as number) - claims.iat > CONSENT_PASS_MAX_SECONDS || (exp as number) <= claims.iat) refuse(`it must expire within ${CONSENT_PASS_MAX_SECONDS} seconds`);
    if ((exp as number) * 1000 <= this.#clock()) refuse('expired');
    const userId = claims['serviceUserId'];
    if (typeof userId !== 'string' || serviceUserRefOf(request.serviceDid, userId) !== request.serviceUserRef) refuse('for another user');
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
  async #signGrant(request: ConsentRequestRow, allowedAction: readonly string[], validUntil: number, requestId: string): Promise<SignedDelegationHop> {
    const { grant } = request;
    const input = {
      invoker: grant.invoker,
      invocationTarget: grant.invocationTarget,
      allowedAction,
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
   * of the request the page showed must match the request as stored (and the
   * stored grant must still hash to it). The form names how long, and which
   * of the scopes asked for the user leaves ticked. Then, and only then, the
   * user's key signs one grant: those scopes, valid exactly that long.
   */
  async approve(
    id: string,
    click: { cookieToken: unknown; formToken: unknown; grantDigest: unknown; duration: unknown; scopes?: unknown },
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
    const allowedAction = chosenScopes(click.scopes, request.grant.allowedAction);
    if (allowedAction === undefined) {
      throw new HelixError(ErrorCode.CONSENT_SCOPES_INVALID, 'Leave at least one of the things asked for ticked, or decline; nothing was signed', 400);
    }
    const claimed = await this.#options.repo.transitionRequest(id, 'pending', { status: 'approved', decidedAt: new Date(this.#clock()), pageTokenHash: null });
    if (!claimed) throw new HelixError(ErrorCode.CONSENT_REQUEST_CLOSED, 'This consent request is closed', 410);
    let hop: SignedDelegationHop;
    try {
      hop = await this.#signGrant(request, allowedAction, validUntil, requestId);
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
      authorization: { source: 'delegation', decision: 'allowed', delegationRef: hop.id, scopeId: scopeReference(allowedAction) },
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
      // Whose request the user declined, at which service, and for what.
      actor: publicDid(request.agentDid),
      resource: publicDid(request.serviceDid),
      authorization: { source: 'delegation', decision: 'denied', scopeId: scopeReference(request.grant.allowedAction) },
      details: { family: 'consent', phase: 'denied', consentRef: id },
    });
    return { returnUrl: request.returnUrl };
  }

  /** `GET /v1/consent/requests/:id`: where the request stands, and once approved the grant the user signed. */
  async result(id: string): Promise<ConsentRequestResult> {
    const request = await this.#options.repo.findRequest(id);
    if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
    const late = request.status === 'pending' && request.expiresAt.getTime() <= this.#clock();
    if (late) await this.#options.repo.transitionRequest(id, 'pending', { status: 'expired', pageTokenHash: null });
    const base: ConsentRequestResult = { id, status: late ? 'expired' : request.status, expiresAt: seconds(request.expiresAt) };
    // Approved but not signed yet (the click is still signing): pending until the grant exists.
    if (request.status !== 'approved' || request.consentId === null) return base.status === 'approved' ? { ...base, status: 'pending' } : base;
    const [hop] = await this.#options.credentials.chainOf(request.consentId);
    return { ...base, consentId: request.consentId, ...(hop === undefined ? {} : { hop }) };
  }

  /** `grants` that are neither revoked nor past their end, newest first. */
  #live(grants: ReadonlyArray<{ revokedAt: string | null; credential: SignedDelegationHop }>): SignedDelegationHop[] {
    const now = this.#clock();
    return grants
      .filter((grant) => grant.revokedAt === null && Date.parse(grant.credential.validUntil) > now)
      .map((grant) => grant.credential)
      .reverse();
  }

  /** The live grants the user of (service, user ref) gave, to `agentDid` when it is named; newest first. */
  async #userGrants(serviceDid: string, serviceUserRef: string, agentDid?: string): Promise<SignedDelegationHop[]> {
    const key = await this.#options.repo.findLiveUserKey(serviceDid, serviceUserRef);
    if (!key) return [];
    return this.#live(await this.#options.credentials.grantsIssuedBy(key.did, agentDid)).filter((grant) => grant.credentialSubject.invocationTarget === serviceDid);
  }

  /**
   * `POST /v1/consent/grants`: live grants, newest first, in a request the
   * reader signs. What it may read depends on who signs:
   *
   * - **A service** (a DID this deployment knows as one) reads the grants its
   *   user `serviceUserId` gave at it, to any agent or to `agentDid` only.
   * - **An agent** reads grants given to it: those a user gave it at a
   *   service (`serviceDid` and `serviceUserId`, the service's own id for
   *   the user), those that already cover a consent request a service just
   *   handed it (`requestId`), those it filed under its own id for the
   *   person (`serviceDid` and `appUserId`, or the deprecated `forUser`),
   *   or, naming nothing, all of them (at `serviceDid` only, when it names
   *   one).
   */
  async findGrants(jws: unknown): Promise<{ grants: SignedDelegationHop[] }> {
    const claims = await this.#verify(jws, CONSENT_LOOKUP_TYP, this.audiences.grants);
    const { requestId, serviceDid, serviceUserId, agentDid } = claims;
    const userId = (): string => {
      if (typeof serviceUserId !== 'string' || serviceUserId.length === 0 || serviceUserId.length > 256) invalid('serviceUserId must name the service user (1 to 256 characters)');
      return serviceUserId as string;
    };
    if ((await this.#options.serviceOf(claims.iss)) !== undefined) {
      // A service: its own users' grants at itself, never another service's.
      if (requestId !== undefined || (serviceDid !== undefined && serviceDid !== claims.iss)) invalid('a service reads the grants given at itself: name serviceUserId, and agentDid to narrow');
      if (agentDid !== undefined && (typeof agentDid !== 'string' || !agentDid.startsWith('did:'))) invalid('agentDid must be an agent DID');
      return { grants: await this.#userGrants(claims.iss, serviceUserRefOf(claims.iss, userId()), agentDid as string | undefined) };
    }
    const label = readAgentLabel(claims);
    if (label !== undefined) {
      // The agent's own filing: its live grants at `serviceDid` it filed under this label when it picked them up.
      if (typeof serviceDid !== 'string' || !serviceDid.startsWith('did:')) invalid('serviceDid must be the service DID: grants are filed per service');
      const filed = new Set(
        (await this.#options.repo.listLabelledRequests(serviceDid as string, claims.iss, agentLabelHash(claims.iss, label))).map((row) => row.consentId).filter((id): id is string => id !== null),
      );
      if (filed.size === 0) return { grants: [] };
      const given = (await this.#options.credentials.grantsGivenTo(claims.iss)).filter(
        (grant) => filed.has(grant.credential.id) && grant.credential.credentialSubject.invocationTarget === serviceDid,
      );
      return { grants: this.#live(given) };
    }
    if (requestId !== undefined) {
      if (typeof requestId !== 'string' || requestId.length === 0) invalid('requestId must name a consent request');
      const request = await this.#options.repo.findRequest(requestId as string);
      if (!request) throw new HelixError(ErrorCode.CONSENT_REQUEST_NOT_FOUND, 'Consent request not found', 404);
      if (request.agentDid !== claims.iss) {
        throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'Only the agent a consent request names may read its grants', 403);
      }
      const asked = request.grant.allowedAction;
      const grants = await this.#userGrants(request.serviceDid, request.serviceUserRef, claims.iss);
      return { grants: grants.filter((grant) => asked.every((scope) => grant.credentialSubject.allowedAction.includes(scope))) };
    }
    if (serviceDid !== undefined && (typeof serviceDid !== 'string' || !serviceDid.startsWith('did:'))) invalid('serviceDid must be the service DID');
    if (serviceUserId !== undefined) {
      if (serviceDid === undefined) invalid('serviceUserId is the service\'s own id for the user: name serviceDid with it');
      return { grants: await this.#userGrants(serviceDid as string, serviceUserRefOf(serviceDid as string, userId()), claims.iss) };
    }
    // Every grant a user gave this agent: a first link signed by a user key of this deployment.
    const mine: Array<{ revokedAt: string | null; credential: SignedDelegationHop }> = [];
    for (const grant of await this.#options.credentials.grantsGivenTo(claims.iss)) {
      if (serviceDid !== undefined && grant.credential.credentialSubject.invocationTarget !== serviceDid) continue;
      if ((await this.#options.repo.findUserKey(grant.credential.issuer)) !== null) mine.push(grant);
    }
    return { grants: this.#live(mine) };
  }

  /** The grant `id` and the user key that signed it, when `id` is a first link a user of this deployment signed. */
  async #grant(id: unknown): Promise<{ id: string; key: UserKeyRow; hop: SignedDelegationHop }> {
    if (typeof id !== 'string' || id.length === 0) invalid('consentId is required');
    const chain = await this.#options.credentials.chainOf(id as string);
    const key = chain.length === 1 ? await this.#options.repo.findUserKey(chain[0]!.issuer) : null;
    if (!key) throw new HelixError(ErrorCode.CONSENT_NOT_FOUND, 'Consent not found', 404);
    return { id: id as string, key, hop: chain[0]! };
  }

  /**
   * `POST /v1/consent/withdrawals`: a withdrawal on the user's behalf, in a
   * request signed by the service the consent was given at (the user
   * withdrew in its settings) or by the agent it was given to (the user said
   * so in chat). The grant is revoked by a request signed under the user's
   * key, and every link under it with it. Neither can revoke in the user's
   * name any other way.
   */
  async withdrawConsent(jws: unknown, requestId: string): Promise<WithdrawnConsent> {
    const claims = await this.#verify(jws, CONSENT_WITHDRAWAL_TYP, this.audiences.withdrawals);
    const grant = await this.#grant(claims['consentId']);
    if (claims.iss !== grant.key.serviceDid && claims.iss !== grant.hop.credentialSubject.invoker) {
      throw new HelixError(ErrorCode.CONSENT_REQUEST_INVALID, 'Only the service the consent was given at, or the agent it was given to, may withdraw it', 403);
    }
    const withdrawn = await this.#withdraw(grant, requestId);
    if (withdrawn === null) throw new HelixError(ErrorCode.CONSENT_WITHDRAWN, 'This consent is already withdrawn', 409);
    return withdrawn;
  }

  /** The agent a grant was given to, for a host deciding whether its caller owns that agent. Throws when `consentId` names no grant. */
  async agentOfConsent(consentId: string): Promise<string> {
    return (await this.#grant(consentId)).hop.credentialSubject.invoker as string;
  }

  /**
   * A withdrawal the host decided, with no signed request: the account that
   * owns the agent a grant was given to removes it (the host checks that
   * first, {@link agentOfConsent}). Same effect as a signed withdrawal. Null
   * when it is already withdrawn.
   */
  async withdrawConsentById(consentId: string, requestId: string): Promise<WithdrawnConsent | null> {
    return this.#withdraw(await this.#grant(consentId), requestId);
  }

  async #withdraw(grant: { id: string; key: UserKeyRow; hop: SignedDelegationHop }, requestId: string): Promise<WithdrawnConsent | null> {
    const { id, key, hop } = grant;
    // A shredded key signed nothing that is still valid: there is nothing left to revoke under it.
    if (key.shreddedAt !== null) throw new HelixError(ErrorCode.USER_KEY_NOT_SIGNABLE, 'The user key of this consent is gone', 409);
    try {
      // Recorded as the grant's revocation, with why and what was consented to beside it.
      const outcome = await this.#options.revocations.revoke(id, this.#options.userKeys.signerOf(key), requestId, {
        reason: CONSENT_WITHDRAWN_REASON,
        authorization: { source: 'delegation', decision: 'denied', delegationRef: id, scopeId: scopeReference(hop.credentialSubject.allowedAction) },
        responsibleParty: key.serviceDid,
      });
      return { consentId: id, userDid: key.did, revoked: outcome.revoked };
    } catch (error) {
      if (error instanceof HelixError && error.code === ErrorCode.VC_ALREADY_REVOKED) return null;
      throw error;
    }
  }
}
