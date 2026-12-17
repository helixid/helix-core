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
 * The OAuth 2.1 authorization server MCP clients use without any Helix SDK
 * (MCP Authorization, revision 2025-06-18): RFC 8414 metadata, RFC 7591
 * dynamic client registration, the authorization code flow with PKCE S256
 * and an RFC 8707 `resource`, RFC 9068 JWT access tokens, rotating refresh
 * tokens, RFC 7009 revocation and RFC 7662 introspection.
 *
 * Every token acts for a Helix-held agent DID bound to one (client, service,
 * service user) and carries the user's consent grant:
 *
 * 1. `authorize`: the client's request is checked against its registration
 *    and the provider's resource registration, stored, bound to the browser
 *    (a cookie), and the browser is sent to the provider's own login page.
 * 2. `completeLogin`: the provider logs its user in and sends the browser
 *    back with a login assertion it signed (`helix-oauth-login+jwt`, like a
 *    consent pass). Helix finds or creates the agent for that user and asks
 *    consent for it, skipping the page when a live grant already covers it.
 * 3. `completeConsent`: back from the consent page, the approved grant is
 *    turned into a one-time code for the client's redirect URI.
 * 4. `token`: the code (with its PKCE verifier) or a refresh token gives an
 *    access token; every refresh checks the grant, the agent, the binding,
 *    the resource and the service again, and a reused refresh token revokes
 *    its whole family.
 *
 * Agents, grants and consent requests stay with their own services; this one
 * reaches them through the ports in its options. One-time use (codes, login
 * assertions, refresh tokens) is a compare-and-set in the database, never a
 * per-process store, so it holds across instances.
 */

import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature } from 'node:crypto';
import { digestText, publicDid, type AuditEventInput, type AuditTrail, type PartyRef } from '../../core/audit/index.js';
import { readJwsHeader, signJws, type DidResolver } from '../../core/crypto/jws.js';
import { ErrorCode } from '../../core/errors/codes.js';
import { HelixError } from '../../core/errors/HelixError.js';
import {
  OAUTH_REGISTRATION_POLICIES,
  type OAuthAgentBindingRow,
  type OAuthAuthorizationRequestRow,
  type OAuthClientAuthMethod,
  type OAuthClientRow,
  type OAuthRegistrationPolicy,
  type OAuthRepository,
  type OAuthResourcePatch,
  type OAuthResourceRow,
} from '../../repositories/oauth.repository.js';
import { MemoryJtiStore, signRequest, verifySignedRequest, type JtiStore } from '../consent/signed-request.js';
import { serviceUserRefOf } from '../consent/user-key.service.js';
import type { Signer } from '../../core/crypto/signer.js';
import type { OAuthPublicJwk, OAuthSigningKey } from './oauth-keys.js';
import {
  canonicalResource,
  isScopeToken,
  matchRedirectUri,
  MAX_REDIRECT_URIS,
  OAuthError,
  parseScopeParameter,
  readLoginUrl,
  readRedirectUri,
} from './oauth-validation.js';

/** The login assertion a provider signs after logging its user in. */
export const OAUTH_LOGIN_TYP = 'helix-oauth-login+jwt';
/** The longest a login assertion may live (`exp - iat`): the provider redirects at once. */
export const OAUTH_LOGIN_MAX_SECONDS = 120;
/** The query parameter carrying the authorization id to the provider's login page. */
export const OAUTH_AUTHORIZATION_PARAM = 'helix_authorization';
/** The access token's JOSE `typ` (RFC 9068). */
export const OAUTH_ACCESS_TOKEN_TYP = 'at+jwt';

export const DEFAULT_OAUTH_ACCESS_TOKEN_TTL_SECONDS = 600;
export const DEFAULT_OAUTH_REFRESH_TOKEN_TTL_DAYS = 30;
export const DEFAULT_OAUTH_AUTHORIZATION_TTL_SECONDS = 600;
export const DEFAULT_OAUTH_CODE_TTL_SECONDS = 60;
export const DEFAULT_OAUTH_CLIENT_IDLE_DAYS = 90;
export const DEFAULT_OAUTH_GRANT_WINDOW_SECONDS = 30 * 24 * 60 * 60;
export const DEFAULT_OAUTH_MAX_GRANT_WINDOW_SECONDS = 365 * 24 * 60 * 60;

const MAX_CLIENT_NAME_LENGTH = 100;
const MAX_DISPLAY_NAME_LENGTH = 100;
const MAX_RESOURCE_SCOPES = 50;
const MAX_ALLOWED_CLIENTS = 100;
const MAX_STATE_LENGTH = 1024;
const MAX_AGENT_NAME_LENGTH = 120;
const UNNAMED_CLIENT = 'Unnamed app';
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const SUPPORTED_GRANT_TYPES = ['authorization_code', 'refresh_token'] as const;

/** The browser-binding cookie of one authorization request. */
export const oauthBrowserCookieName = (authorizationId: string): string => `helix_oauth_${authorizationId}`;

// ------------------------------------------------------------ ports

/** The custody side: Helix-held agents created for OAuth clients. */
export interface OAuthAgentPort {
  /** Creates a Helix-held agent attested for `scopes`, acting at `serviceDid` through `clientId`; its DID. */
  create(input: { name: string; scopes: string[]; serviceDid: string; clientId: string }, requestId: string): Promise<string>;
  /** Issues the capability attestations the agent lacks among `scopes`. */
  ensureScopes(agentDid: string, scopes: string[], serviceDid: string, requestId: string): Promise<void>;
  isActive(agentDid: string): Promise<boolean>;
  /** Revokes the agent (its key and everything it holds). */
  revoke(agentDid: string, requestId: string): Promise<void>;
}

/** A consent grant (a user's root delegation credential) as the server needs it. */
export interface OAuthGrantView {
  id: string;
  agentDid: string;
  serviceDid: string;
  scopes: string[];
  validUntil: Date;
  /** Neither revoked nor withdrawn (expiry is judged from `validUntil`). */
  active: boolean;
}

export interface OAuthGrantPort {
  find(grantId: string): Promise<OAuthGrantView | undefined>;
  /** The active, unexpired grants given to `agentDid` at `serviceDid`. */
  liveGrants(agentDid: string, serviceDid: string): Promise<OAuthGrantView[]>;
  /** Revokes a grant (and every link under it) on its user's behalf. */
  revoke(grantId: string, reason: string, requestId: string): Promise<void>;
}

export interface OAuthHostedConsentInput {
  serviceDid: string;
  /** The provider's own id for its user, from the login assertion; consent keeps only its hash. */
  serviceUserId: string;
  agentDid: string;
  scopes: string[];
  /** The longest the user may allow. */
  validUntil: Date;
  display: { serviceName: string; logoUrl?: string | undefined };
  /** The client, shown as unverified, and where it will return. */
  client: { name: string; redirectHost: string };
  /** Where the consent page sends the browser once the user decides. */
  returnUrl: string;
}

/** The consent side: a consent request made by Helix itself (the login assertion authenticated the service). */
export interface OAuthConsentPort {
  /** Asks consent, answering at once with a live grant that already covers it. */
  createHostedRequest(input: OAuthHostedConsentInput, requestId: string): Promise<{ id: string; status: 'pending' | 'approved'; consentId?: string | undefined }>;
  state(consentRequestId: string): Promise<{ status: 'pending' | 'approved' | 'denied' | 'expired'; consentId?: string | undefined }>;
}

export interface OAuthServiceOptions {
  repo: OAuthRepository;
  signingKey: OAuthSigningKey;
  /** The issuer: the API's base URL, no path. */
  issuer: string;
  /** Resolves the DID documents login assertions are checked against. */
  resolveDid: DidResolver;
  agents: OAuthAgentPort;
  grants: OAuthGrantPort;
  consent: OAuthConsentPort;
  /** The service when this deployment knows it (and it is not revoked), else undefined. */
  serviceOf?: ((serviceDid: string) => Promise<{ name?: string | undefined } | undefined>) | undefined;
  audit?: AuditTrail | undefined;
  /** Open dynamic client registration; default true. */
  registrationEnabled?: boolean | undefined;
  accessTokenTtlSeconds?: number | undefined;
  refreshTokenTtlDays?: number | undefined;
  authorizationTtlSeconds?: number | undefined;
  codeTtlSeconds?: number | undefined;
  /** Clients unused this long are disabled by `sweep`; 0 never. */
  clientIdleDays?: number | undefined;
  /** The longest grant window a resource may ask for (CONSENT_MAX_WINDOW_SECONDS). */
  maxGrantWindowSeconds?: number | undefined;
  clock?: (() => number) | undefined;
}

// ------------------------------------------------------------ results

/** What a browser endpoint answers. */
export type OAuthBrowserOutcome =
  /** Send the browser to `url`: the client's redirect URI (a code or an error). */
  | { kind: 'redirect'; url: string }
  /** Open the consent page for `consentRequestId`; it returns to `/oauth/authorize/consented`. */
  | { kind: 'consent'; consentRequestId: string; authorizationId: string }
  /** Show an error page (nothing may be sent to a redirect URI not yet validated). */
  | { kind: 'error'; status: number; error: string; description: string };

/** `authorize`'s answer: set the cookie, then send the browser to the provider's login page. */
export type OAuthAuthorizeOutcome =
  | { kind: 'login'; url: string; authorizationId: string; cookieName: string; browserToken: string; expiresAt: Date }
  | Exclude<OAuthBrowserOutcome, { kind: 'consent' }>;

export interface OAuthClientRegistration {
  client_id: string;
  client_id_issued_at: number;
  client_secret?: string;
  client_secret_expires_at?: number;
  client_name: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: ['code'];
  token_endpoint_auth_method: OAuthClientAuthMethod;
}

/** How the client authenticated at the token, revocation endpoints (the route reads the request). */
export interface OAuthClientCredentials {
  clientId: string;
  clientSecret?: string | undefined;
  method: OAuthClientAuthMethod;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token?: string;
  scope: string;
}

/** RFC 9068 claims of an access token this server signs. */
export interface OAuthAccessTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  act: { sub: string };
  client_id: string;
  scope: string;
  helix_grant: string;
  helix_service: string;
  sid: string;
  iat: number;
  nbf: number;
  exp: number;
  jti: string;
}

export type OAuthIntrospection =
  | { active: false }
  | {
      active: true;
      token_type: 'Bearer' | 'refresh_token';
      scope: string;
      client_id: string;
      sub: string;
      aud: string;
      iss: string;
      exp: number;
      iat: number;
      act: { sub: string };
      helix_grant: string;
      helix_service: string;
    };

// ------------------------------------------------------------ helpers

/** A resource registration's fields as read from a request; absent ones are left unchanged. */
interface ResourceFields {
  loginUrl?: string;
  displayName?: string;
  logoUrl?: string | null;
  scopes?: string[];
  defaultScopes?: string[] | null;
  registrationPolicy?: OAuthRegistrationPolicy;
  allowedClientIds?: string[] | null;
  grantWindowSeconds?: number;
}

/** What a token still stands on. */
interface LiveContext {
  resource: OAuthResourceRow;
  binding: OAuthAgentBindingRow;
  grant: OAuthGrantView;
}

const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex');
const randomToken = (bytes = 32): string => randomBytes(bytes).toString('base64url');
const seconds = (ms: number): number => Math.floor(ms / 1000);
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

function sameHash(value: string, hash: string): boolean {
  const left = Buffer.from(sha256(value), 'hex');
  const right = Buffer.from(hash, 'hex');
  return left.length === right.length && timingSafeEqual(left, right);
}

/** A client, which is not a DID: recorded as a commitment to its id. */
function clientParty(clientId: string): PartyRef {
  return { kind: 'keyed_commitment', value: digestText(`oauth-client\u0000${clientId}`), keyId: 'helix-oauth-client-v1' };
}

function reportAuditFailure(error: unknown): void {
  console.error('AUDIT_RECORD_FAILED', error instanceof Error ? error.message : String(error));
}

function resourceInvalid(message: string): never {
  throw new HelixError(ErrorCode.OAUTH_RESOURCE_INVALID, message, 400);
}

function readScopeList(value: unknown, name: string, max: number): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > max || value.some((scope) => !isScopeToken(scope))) {
    resourceInvalid(`${name} must be 1 to ${max} scope tokens`);
  }
  if (new Set(value).size !== value.length) resourceInvalid(`${name} lists a scope twice`);
  return [...(value as string[])];
}

/** One query or form parameter: absent, or exactly one string (a repeated parameter is refused, RFC 6749 §3.1). */
function single(params: Record<string, unknown>, name: string): string | undefined | null {
  const value = params[name];
  if (value === undefined) return undefined;
  return typeof value === 'string' ? value : null;
}

export class OAuthService {
  readonly #options: OAuthServiceOptions;
  readonly #repo: OAuthRepository;
  readonly #issuer: string;
  readonly #clock: () => number;
  readonly #jtis: JtiStore;
  readonly #accessTtl: number;
  readonly #refreshTtlMs: number;
  readonly #authorizationTtl: number;
  readonly #codeTtl: number;
  readonly #clientIdleDays: number;
  readonly #maxGrantWindow: number;
  #sweepTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options: OAuthServiceOptions) {
    this.#options = options;
    this.#repo = options.repo;
    this.#issuer = options.issuer.replace(/\/+$/, '');
    this.#clock = options.clock ?? Date.now;
    // Login assertions are spent by the authorization row's compare-and-set; this only refuses a replay early.
    this.#jtis = new MemoryJtiStore(this.#clock);
    this.#accessTtl = options.accessTokenTtlSeconds ?? DEFAULT_OAUTH_ACCESS_TOKEN_TTL_SECONDS;
    this.#refreshTtlMs = (options.refreshTokenTtlDays ?? DEFAULT_OAUTH_REFRESH_TOKEN_TTL_DAYS) * 86_400_000;
    this.#authorizationTtl = options.authorizationTtlSeconds ?? DEFAULT_OAUTH_AUTHORIZATION_TTL_SECONDS;
    this.#codeTtl = options.codeTtlSeconds ?? DEFAULT_OAUTH_CODE_TTL_SECONDS;
    this.#clientIdleDays = options.clientIdleDays ?? DEFAULT_OAUTH_CLIENT_IDLE_DAYS;
    this.#maxGrantWindow = options.maxGrantWindowSeconds ?? DEFAULT_OAUTH_MAX_GRANT_WINDOW_SECONDS;
  }

  get issuer(): string {
    return this.#issuer;
  }

  get endpoints(): {
    authorization: string;
    login: string;
    consented: string;
    token: string;
    registration: string;
    revocation: string;
    introspection: string;
    jwks: string;
  } {
    const base = `${this.#issuer}/oauth`;
    return {
      authorization: `${base}/authorize`,
      login: `${base}/authorize/login`,
      consented: `${base}/authorize/consented`,
      token: `${base}/token`,
      registration: `${base}/register`,
      revocation: `${base}/revoke`,
      introspection: `${base}/introspect`,
      jwks: `${base}/jwks.json`,
    };
  }

  get registrationEnabled(): boolean {
    return this.#options.registrationEnabled ?? true;
  }

  #audit(input: AuditEventInput): void {
    if (this.#options.audit === undefined) return;
    try {
      this.#options.audit.record(input).catch(reportAuditFailure);
    } catch (error) {
      reportAuditFailure(error);
    }
  }

  // ------------------------------------------------------------ discovery

  /** RFC 8414 authorization server metadata. */
  metadata(): Record<string, unknown> {
    const endpoints = this.endpoints;
    return {
      issuer: this.#issuer,
      authorization_endpoint: endpoints.authorization,
      token_endpoint: endpoints.token,
      ...(this.registrationEnabled ? { registration_endpoint: endpoints.registration } : {}),
      revocation_endpoint: endpoints.revocation,
      introspection_endpoint: endpoints.introspection,
      jwks_uri: endpoints.jwks,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: [...SUPPORTED_GRANT_TYPES],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_basic'],
      revocation_endpoint_auth_methods_supported: ['none', 'client_secret_basic'],
      introspection_endpoint_auth_methods_supported: ['client_secret_basic'],
      authorization_response_iss_parameter_supported: true,
    };
  }

  /** The keys tokens are verified with: the current one, then the retired ones. */
  jwks(): { keys: OAuthPublicJwk[] } {
    return { keys: [this.#options.signingKey.publicJwk, ...this.#options.signingKey.previousPublicJwks] };
  }

  // ------------------------------------------------------------ client registration (RFC 7591)

  async registerClient(body: unknown, requestId: string): Promise<OAuthClientRegistration> {
    if (!this.registrationEnabled) throw new OAuthError('invalid_request', 'Dynamic client registration is disabled on this server', 403);
    if (!isRecord(body)) throw new OAuthError('invalid_client_metadata', 'The registration must be a JSON object');
    if (body['software_statement'] !== undefined) {
      throw new OAuthError('unapproved_software_statement', 'Software statements are not accepted');
    }
    const uris = body['redirect_uris'];
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS) {
      throw new OAuthError('invalid_redirect_uri', `redirect_uris must list 1 to ${MAX_REDIRECT_URIS} URIs`);
    }
    const redirectUris = uris.map((uri) => {
      const checked = readRedirectUri(uri);
      if (checked === undefined) {
        throw new OAuthError('invalid_redirect_uri', 'Each redirect URI must be https, or http on a loopback host (127.0.0.1, [::1], localhost), without a fragment');
      }
      return checked;
    });
    const method = body['token_endpoint_auth_method'] ?? 'client_secret_basic';
    if (method !== 'none' && method !== 'client_secret_basic') {
      throw new OAuthError('invalid_client_metadata', 'token_endpoint_auth_method must be none or client_secret_basic');
    }
    const grantTypes = body['grant_types'] ?? ['authorization_code'];
    if (
      !Array.isArray(grantTypes) ||
      !grantTypes.includes('authorization_code') ||
      grantTypes.some((type) => !(SUPPORTED_GRANT_TYPES as readonly unknown[]).includes(type))
    ) {
      throw new OAuthError('invalid_client_metadata', 'grant_types must include authorization_code and may add refresh_token');
    }
    const responseTypes = body['response_types'] ?? ['code'];
    if (!Array.isArray(responseTypes) || responseTypes.length !== 1 || responseTypes[0] !== 'code') {
      throw new OAuthError('invalid_client_metadata', 'response_types must be ["code"]');
    }
    const name = body['client_name'];
    if (name !== undefined && (typeof name !== 'string' || name.trim().length === 0 || name.length > MAX_CLIENT_NAME_LENGTH)) {
      throw new OAuthError('invalid_client_metadata', `client_name must be 1 to ${MAX_CLIENT_NAME_LENGTH} characters`);
    }
    const clientName = typeof name === 'string' ? name.trim() : UNNAMED_CLIENT;
    const clientId = randomToken(16);
    const secret = method === 'client_secret_basic' ? randomToken() : undefined;
    const created = await this.#repo.createClient({
      clientId,
      secretHash: secret === undefined ? null : sha256(secret),
      clientName,
      redirectUris,
      tokenEndpointAuthMethod: method,
      grantTypes: [...new Set(grantTypes as string[])],
    });
    this.#audit({
      eventType: 'configuration.changed',
      action: { category: 'oauth', name: 'client_registered' },
      outcome: 'succeeded',
      correlationId: requestId,
      resource: clientParty(clientId),
      details: {
        family: 'key',
        phase: 'configuration_changed',
        configurationDigest: digestText(JSON.stringify({ clientId, clientName, redirectUris, method, grantTypes: created.grantTypes })),
      },
    });
    return {
      client_id: clientId,
      client_id_issued_at: seconds(created.createdAt.getTime()),
      ...(secret === undefined ? {} : { client_secret: secret, client_secret_expires_at: 0 }),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: created.grantTypes,
      response_types: ['code'],
      token_endpoint_auth_method: method,
    };
  }

  /** The client, when the credentials authenticate it; `invalid_client` (401) otherwise. */
  async authenticateClient(credentials: OAuthClientCredentials): Promise<OAuthClientRow> {
    const refuse = (): never => {
      throw new OAuthError('invalid_client', 'Client authentication failed', 401);
    };
    const client = await this.#repo.findClient(credentials.clientId);
    if (!client || client.disabledAt !== null) return refuse();
    if (client.tokenEndpointAuthMethod === 'client_secret_basic') {
      if (credentials.method !== 'client_secret_basic' || credentials.clientSecret === undefined || client.secretHash === null) refuse();
      if (!sameHash(credentials.clientSecret!, client.secretHash!)) refuse();
    } else if (credentials.method !== 'none' || credentials.clientSecret !== undefined) {
      refuse();
    }
    await this.#repo.touchClient(client.clientId, new Date(this.#clock()));
    return client;
  }

  // ------------------------------------------------------------ resource registrations

  /** Registers an MCP server (a resource) of `serviceDid`. The caller has checked who may. */
  async createResource(serviceDid: string, body: unknown, requestId: string): Promise<OAuthResourceRow> {
    const service = await this.#knownService(serviceDid);
    if (!isRecord(body)) resourceInvalid('The registration must be a JSON object');
    const resource = canonicalResource(body['resource']);
    if (resource === undefined) resourceInvalid('resource must be the MCP server URL: https (or http on a loopback host), without a query or fragment');
    const fields = this.#readResourceFields(body, true);
    const displayName = fields.displayName ?? service.name;
    if (displayName === undefined) resourceInvalid('displayName is required (the service has no name to use)');
    const scopes = fields.scopes!;
    const row = {
      id: randomToken(16),
      resource: resource!,
      serviceDid,
      loginUrl: fields.loginUrl!,
      displayName: displayName!.slice(0, MAX_DISPLAY_NAME_LENGTH),
      logoUrl: fields.logoUrl ?? null,
      scopes,
      defaultScopes: fields.defaultScopes ?? null,
      registrationPolicy: fields.registrationPolicy ?? 'open',
      allowedClientIds: fields.allowedClientIds ?? null,
      grantWindowSeconds: fields.grantWindowSeconds ?? Math.min(DEFAULT_OAUTH_GRANT_WINDOW_SECONDS, this.#maxGrantWindow),
    };
    this.#checkResourceConsistency(row);
    const created = await this.#repo.createResource(row);
    if (!created) throw new HelixError(ErrorCode.OAUTH_RESOURCE_CONFLICT, `${resource!} is already registered`, 409);
    this.#auditResource(created, 'resource_registered', requestId);
    return created;
  }

  /** A registration by id, live or revoked; OAUTH_RESOURCE_NOT_FOUND when unknown. */
  async getResource(id: string): Promise<OAuthResourceRow> {
    const row = await this.#repo.findResource(id);
    if (!row) throw new HelixError(ErrorCode.OAUTH_RESOURCE_NOT_FOUND, 'OAuth resource not found', 404);
    return row;
  }

  listResources(serviceDid: string): Promise<OAuthResourceRow[]> {
    return this.#repo.listLiveResources(serviceDid);
  }

  /** Changes a live registration; the resource URL and its service never change. */
  async updateResource(id: string, body: unknown, requestId: string): Promise<OAuthResourceRow> {
    const current = await this.getResource(id);
    if (current.revokedAt !== null) throw new HelixError(ErrorCode.OAUTH_RESOURCE_NOT_FOUND, 'OAuth resource not found', 404);
    if (!isRecord(body)) resourceInvalid('The change must be a JSON object');
    for (const fixed of ['resource', 'serviceDid', 'id']) {
      if (body[fixed] !== undefined) resourceInvalid(`${fixed} cannot be changed: register the new resource instead`);
    }
    const fields = this.#readResourceFields(body, false);
    const patch: OAuthResourcePatch = {};
    if (fields.loginUrl !== undefined) patch.loginUrl = fields.loginUrl;
    if (fields.displayName !== undefined) patch.displayName = fields.displayName.slice(0, MAX_DISPLAY_NAME_LENGTH);
    if (fields.logoUrl !== undefined) patch.logoUrl = fields.logoUrl;
    if (fields.scopes !== undefined) patch.scopes = fields.scopes;
    if (fields.defaultScopes !== undefined) patch.defaultScopes = fields.defaultScopes;
    if (fields.registrationPolicy !== undefined) patch.registrationPolicy = fields.registrationPolicy;
    if (fields.allowedClientIds !== undefined) patch.allowedClientIds = fields.allowedClientIds;
    if (fields.grantWindowSeconds !== undefined) patch.grantWindowSeconds = fields.grantWindowSeconds;
    this.#checkResourceConsistency({ ...current, ...patch });
    const updated = await this.#repo.updateResource(id, patch);
    if (!updated) throw new HelixError(ErrorCode.OAUTH_RESOURCE_NOT_FOUND, 'OAuth resource not found', 404);
    this.#auditResource(updated, 'resource_updated', requestId);
    return updated;
  }

  /** Ends a registration: no new authorization, and no refresh, for its resource. */
  async revokeResource(id: string, requestId: string): Promise<void> {
    const current = await this.getResource(id);
    if (!(await this.#repo.revokeResource(id, new Date(this.#clock())))) {
      throw new HelixError(ErrorCode.OAUTH_RESOURCE_NOT_FOUND, 'OAuth resource not found', 404);
    }
    this.#auditResource(current, 'resource_revoked', requestId);
  }

  async #knownService(serviceDid: string): Promise<{ name?: string | undefined }> {
    if (this.#options.serviceOf === undefined) return {};
    const service = await this.#options.serviceOf(serviceDid);
    if (service === undefined) throw new HelixError(ErrorCode.SERVICE_NOT_FOUND, `${serviceDid} is not a service known to this deployment`, 404);
    return service;
  }

  #readResourceFields(body: Record<string, unknown>, creating: boolean): ResourceFields {
    const fields: ResourceFields = {};
    if (body['loginUrl'] !== undefined || creating) {
      const loginUrl = readLoginUrl(body['loginUrl']);
      if (loginUrl === undefined) resourceInvalid('loginUrl must be your login page: https (or http on a loopback host), without a fragment');
      fields.loginUrl = loginUrl!;
    }
    if (body['displayName'] !== undefined) {
      const name = body['displayName'];
      if (typeof name !== 'string' || name.trim().length === 0 || name.length > MAX_DISPLAY_NAME_LENGTH) {
        resourceInvalid(`displayName must be 1 to ${MAX_DISPLAY_NAME_LENGTH} characters`);
      }
      fields.displayName = (name as string).trim();
    }
    if (body['logoUrl'] !== undefined) {
      const logo = body['logoUrl'];
      if (logo !== null && (typeof logo !== 'string' || !/^https:\/\//.test(logo) || logo.length > 2048)) resourceInvalid('logoUrl must be an https URL');
      fields.logoUrl = logo as string | null;
    }
    if (body['scopes'] !== undefined || creating) fields.scopes = readScopeList(body['scopes'], 'scopes', MAX_RESOURCE_SCOPES);
    if (body['defaultScopes'] !== undefined) {
      fields.defaultScopes = body['defaultScopes'] === null ? null : readScopeList(body['defaultScopes'], 'defaultScopes', MAX_RESOURCE_SCOPES);
    }
    if (body['registrationPolicy'] !== undefined) {
      const policy = body['registrationPolicy'];
      if (!(OAUTH_REGISTRATION_POLICIES as readonly unknown[]).includes(policy)) resourceInvalid('registrationPolicy must be open or allowlist');
      fields.registrationPolicy = policy as OAuthRegistrationPolicy;
    }
    if (body['allowedClientIds'] !== undefined) {
      const ids = body['allowedClientIds'];
      if (
        ids !== null &&
        (!Array.isArray(ids) || ids.length > MAX_ALLOWED_CLIENTS || ids.some((id) => typeof id !== 'string' || id.length === 0 || id.length > 256))
      ) {
        resourceInvalid(`allowedClientIds must list at most ${MAX_ALLOWED_CLIENTS} client ids`);
      }
      fields.allowedClientIds = ids === null ? null : [...new Set(ids as string[])];
    }
    if (body['grantWindowSeconds'] !== undefined) {
      const window = body['grantWindowSeconds'];
      if (typeof window !== 'number' || !Number.isInteger(window) || window < 60 || window > this.#maxGrantWindow) {
        resourceInvalid(`grantWindowSeconds must be a whole number from 60 to ${this.#maxGrantWindow}`);
      }
      fields.grantWindowSeconds = window as number;
    }
    return fields;
  }

  #checkResourceConsistency(row: Pick<OAuthResourceRow, 'scopes' | 'defaultScopes' | 'registrationPolicy' | 'allowedClientIds'>): void {
    if (row.defaultScopes !== null && row.defaultScopes.some((scope) => !row.scopes.includes(scope))) {
      resourceInvalid('defaultScopes must be some of scopes');
    }
    if (row.registrationPolicy === 'allowlist' && (row.allowedClientIds === null || row.allowedClientIds.length === 0)) {
      resourceInvalid('registrationPolicy allowlist needs allowedClientIds');
    }
  }

  #auditResource(row: OAuthResourceRow, name: string, requestId: string): void {
    this.#audit({
      eventType: 'configuration.changed',
      action: { category: 'oauth', name },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(row.serviceDid),
      details: {
        family: 'key',
        phase: 'configuration_changed',
        configurationDigest: digestText(
          JSON.stringify({
            id: row.id,
            resource: row.resource,
            loginUrl: row.loginUrl,
            scopes: row.scopes,
            defaultScopes: row.defaultScopes,
            registrationPolicy: row.registrationPolicy,
            allowedClientIds: row.allowedClientIds,
            grantWindowSeconds: row.grantWindowSeconds,
          }),
        ),
      },
    });
  }

  // ------------------------------------------------------------ connected agents

  /** The agents acting at a service through OAuth clients. */
  listBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]> {
    return this.#repo.listLiveBindings(serviceDid);
  }

  async getBinding(id: string): Promise<OAuthAgentBindingRow> {
    const row = await this.#repo.findBinding(id);
    if (!row || row.retiredAt !== null) throw new HelixError(ErrorCode.OAUTH_BINDING_NOT_FOUND, 'Connected agent not found', 404);
    return row;
  }

  /**
   * Disconnects an agent: its binding is retired, its grants at the service
   * revoked (with every refresh token under them) and the agent revoked, so
   * the client's next authorization creates a new agent DID.
   */
  async revokeBinding(id: string, requestId: string): Promise<void> {
    const binding = await this.getBinding(id);
    const now = new Date(this.#clock());
    if (!(await this.#repo.retireBinding(id, now))) throw new HelixError(ErrorCode.OAUTH_BINDING_NOT_FOUND, 'Connected agent not found', 404);
    for (const grant of await this.#options.grants.liveGrants(binding.agentDid, binding.serviceDid)) {
      await this.#options.grants.revoke(grant.id, 'agent_disconnected', requestId);
      await this.#repo.revokeFamiliesOfGrant(grant.id, now, 'agent_disconnected');
    }
    await this.#options.agents.revoke(binding.agentDid, requestId);
    this.#audit({
      eventType: 'configuration.changed',
      action: { category: 'oauth', name: 'agent_disconnected' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(binding.serviceDid),
      resource: publicDid(binding.agentDid),
      details: { family: 'key', phase: 'configuration_changed', configurationDigest: digestText(JSON.stringify({ binding: id, agentDid: binding.agentDid })) },
    });
  }

  // ------------------------------------------------------------ authorization endpoint

  /** `GET /oauth/authorize`: checks the request, stores it, and sends the browser to the provider's login page. */
  async authorize(query: Record<string, unknown>, requestId: string): Promise<OAuthAuthorizeOutcome> {
    const page = (error: string, description: string, status = 400): OAuthAuthorizeOutcome => ({ kind: 'error', status, error, description });
    // Until the redirect URI is known good, nothing is sent to it (RFC 6749 §4.1.2.1).
    const clientId = single(query, 'client_id');
    if (typeof clientId !== 'string' || clientId.length === 0) return page('invalid_request', 'client_id is required (once)');
    const client = await this.#repo.findClient(clientId);
    if (!client || client.disabledAt !== null) return page('invalid_client', 'This app is not registered here, or it was disabled');
    const redirectUri = single(query, 'redirect_uri');
    if (typeof redirectUri !== 'string') return page('invalid_request', 'redirect_uri is required (once)');
    if (!matchRedirectUri(redirectUri, client.redirectUris)) return page('invalid_request', 'redirect_uri is not one this app registered');

    const state = single(query, 'state');
    const fail = (error: string, description: string): OAuthAuthorizeOutcome => ({
      kind: 'redirect',
      url: this.#errorRedirect(redirectUri, error, description, typeof state === 'string' ? state : undefined),
    });
    if (state === null || (typeof state === 'string' && state.length > MAX_STATE_LENGTH)) return fail('invalid_request', 'state must be given at most once, and be short');
    if (single(query, 'response_type') !== 'code') return fail('unsupported_response_type', 'response_type must be code');
    if (!client.grantTypes.includes('authorization_code')) return fail('unauthorized_client', 'This app may not use the authorization code grant');
    const method = single(query, 'code_challenge_method');
    if (method !== 'S256') return fail('invalid_request', 'PKCE is required: code_challenge_method must be S256');
    const challenge = single(query, 'code_challenge');
    if (typeof challenge !== 'string' || !PKCE_CHALLENGE.test(challenge)) return fail('invalid_request', 'code_challenge must be the base64url S256 of the code verifier');
    const resourceParam = single(query, 'resource');
    if (typeof resourceParam !== 'string') return fail('invalid_target', 'resource (the MCP server URL) is required, once');
    const canonical = canonicalResource(resourceParam);
    const resource = canonical === undefined ? null : await this.#repo.findLiveResource(canonical);
    if (!resource) return fail('invalid_target', 'resource is not an MCP server registered here');
    if (resource.registrationPolicy === 'allowlist' && !(resource.allowedClientIds ?? []).includes(client.clientId)) {
      return fail('unauthorized_client', 'This app is not allowed to connect to this server');
    }
    const scopeParam = single(query, 'scope');
    if (scopeParam === null) return fail('invalid_scope', 'scope must be given at most once');
    let scopes = scopeParam === undefined ? (resource.defaultScopes ?? resource.scopes) : parseScopeParameter(scopeParam);
    if (scopes === undefined) return fail('invalid_scope', 'scope must be space-separated scope tokens');
    const unknown = scopes.filter((scope) => !resource.scopes.includes(scope));
    if (unknown.length > 0) return fail('invalid_scope', `This server offers no such scope: ${unknown.join(', ')}`);
    scopes = [...scopes];

    const now = this.#clock();
    const service = this.#options.serviceOf === undefined ? {} : await this.#options.serviceOf(resource.serviceDid);
    if (service === undefined) return fail('invalid_target', 'The service behind this server is not available');
    await this.#repo.expireAuthorizationRequests(new Date(now));
    const browserToken = randomToken();
    const expiresAt = new Date(now + this.#authorizationTtl * 1000);
    const row = await this.#repo.createAuthorizationRequest({
      id: randomToken(16),
      clientId: client.clientId,
      resourceId: resource.id,
      redirectUri,
      state: state ?? null,
      codeChallenge: challenge,
      scopes,
      browserTokenHash: sha256(browserToken),
      expiresAt,
    });
    await this.#repo.touchClient(client.clientId, new Date(now));
    const login = new URL(resource.loginUrl);
    login.searchParams.set(OAUTH_AUTHORIZATION_PARAM, row.id);
    this.#audit({
      eventType: 'authorization.evaluated',
      action: { category: 'oauth', name: 'authorize_started' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: clientParty(client.clientId),
      resource: publicDid(resource.serviceDid),
      authorization: { source: 'policy', decision: 'needs_authorization', scopeId: scopes.join(' ').slice(0, 256) },
      details: { family: 'authorization', phase: 'evaluated' },
    });
    return { kind: 'login', url: login.toString(), authorizationId: row.id, cookieName: oauthBrowserCookieName(row.id), browserToken, expiresAt };
  }

  #errorRedirect(redirectUri: string, error: string, description: string, state: string | undefined | null): string {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    url.searchParams.set('error_description', description);
    if (typeof state === 'string') url.searchParams.set('state', state);
    url.searchParams.set('iss', this.#issuer);
    return url.toString();
  }

  /** The authorization request the browser is bound to, still open in `status`; an error outcome otherwise. */
  async #openRequest(
    authorizationId: unknown,
    cookies: Readonly<Record<string, string | undefined>>,
    status: 'pending' | 'logged_in',
  ): Promise<OAuthAuthorizationRequestRow | Extract<OAuthBrowserOutcome, { kind: 'error' }>> {
    const error = (description: string, status = 400): Extract<OAuthBrowserOutcome, { kind: 'error' }> => ({
      kind: 'error',
      status,
      error: 'invalid_request',
      description,
    });
    if (typeof authorizationId !== 'string' || authorizationId.length === 0 || authorizationId.length > 64) return error('No authorization request named');
    const row = await this.#repo.findAuthorizationRequest(authorizationId);
    if (!row) return error('This authorization request is unknown; start again from the app', 404);
    const cookie = cookies[oauthBrowserCookieName(row.id)];
    if (typeof cookie !== 'string' || !sameHash(cookie, row.browserTokenHash)) {
      return error('This sign-in was started in another browser; start again from the app', 403);
    }
    if (row.status === status && row.expiresAt.getTime() <= this.#clock()) {
      await this.#repo.transitionAuthorizationRequest(row.id, status, { status: 'expired' });
      return error('This sign-in took too long; start again from the app', 410);
    }
    if (row.status !== status) return error('This sign-in has already been completed; start again from the app', 410);
    return row;
  }

  /**
   * `GET /oauth/authorize/login?assertion=`: the provider logged its user in
   * and vouches for them in a login assertion signed with its DID's key.
   * Finds or creates the user's agent for this client, then asks consent.
   */
  async completeLogin(
    input: { assertion: unknown; cookies: Readonly<Record<string, string | undefined>> },
    requestId: string,
  ): Promise<OAuthBrowserOutcome> {
    const error = (description: string, status = 400): OAuthBrowserOutcome => ({ kind: 'error', status, error: 'invalid_request', description });
    let claims: Awaited<ReturnType<typeof verifySignedRequest>>;
    try {
      claims = await verifySignedRequest(input.assertion, {
        typ: OAUTH_LOGIN_TYP,
        audience: this.endpoints.login,
        resolveDid: this.#options.resolveDid,
        jtis: this.#jtis,
        clock: this.#clock,
      });
    } catch (cause) {
      if (cause instanceof HelixError) return error(`The sign-in link is not valid (${cause.message}); start again from the app`, cause.httpStatus === 401 ? 401 : 400);
      throw cause;
    }
    const exp = claims['exp'];
    if (typeof exp !== 'number' || !Number.isInteger(exp) || exp <= claims.iat || exp - claims.iat > OAUTH_LOGIN_MAX_SECONDS) {
      return error(`The sign-in link must expire within ${OAUTH_LOGIN_MAX_SECONDS} seconds`);
    }
    if (exp * 1000 <= this.#clock()) return error('The sign-in link has expired; start again from the app');
    const userId = claims['serviceUserId'];
    if (typeof userId !== 'string' || userId.length === 0 || userId.length > 256) return error('The sign-in link names no user');

    const opened = await this.#openRequest(claims['authorizationId'], input.cookies, 'pending');
    if ('kind' in opened) return opened;
    const resource = await this.#repo.findResource(opened.resourceId);
    const client = await this.#repo.findClient(opened.clientId);
    if (!resource || !client) return error('This authorization request is unknown; start again from the app', 404);
    if (claims.iss !== resource.serviceDid) return error('The sign-in link was signed by another service', 403);
    const deny = (code: string, description: string): OAuthBrowserOutcome => ({
      kind: 'redirect',
      url: this.#errorRedirect(opened.redirectUri, code, description, opened.state),
    });
    if (resource.revokedAt !== null) return deny('invalid_target', 'This MCP server is no longer registered');
    if (client.disabledAt !== null) return deny('unauthorized_client', 'This app was disabled');

    const serviceUserRef = serviceUserRefOf(resource.serviceDid, userId);
    // The assertion is spent here: only one browser request moves the authorization past pending.
    const loggedIn = await this.#repo.transitionAuthorizationRequest(opened.id, 'pending', { status: 'logged_in', serviceUserRef });
    if (!loggedIn) return error('This sign-in has already been completed; start again from the app', 410);

    const { agentDid, created } = await this.#agentFor(client, resource, serviceUserRef, loggedIn.scopes, requestId);
    const held = await this.#options.grants.liveGrants(agentDid, resource.serviceDid);
    // A new grant replaces the old ones, so it asks for what they allowed as well.
    const asked = resource.scopes.filter((scope) => loggedIn.scopes.includes(scope) || held.some((grant) => grant.scopes.includes(scope)));
    if (!created) await this.#options.agents.ensureScopes(agentDid, asked, resource.serviceDid, requestId);
    const consent = await this.#options.consent.createHostedRequest(
      {
        serviceDid: resource.serviceDid,
        serviceUserId: userId,
        agentDid,
        scopes: asked,
        validUntil: new Date(this.#clock() + resource.grantWindowSeconds * 1000),
        display: { serviceName: resource.displayName, ...(resource.logoUrl === null ? {} : { logoUrl: resource.logoUrl }) },
        client: { name: client.clientName, redirectHost: new URL(loggedIn.redirectUri).host },
        returnUrl: `${this.endpoints.consented}?authorization=${encodeURIComponent(loggedIn.id)}`,
      },
      requestId,
    );
    const withConsent = await this.#repo.transitionAuthorizationRequest(loggedIn.id, 'logged_in', { agentDid, consentRequestId: consent.id });
    if (!withConsent) return error('This sign-in has already been completed; start again from the app', 410);
    if (consent.status === 'approved' && consent.consentId !== undefined) {
      return this.#issueCode(withConsent, resource, consent.consentId, requestId);
    }
    return { kind: 'consent', consentRequestId: consent.id, authorizationId: withConsent.id };
  }

  /**
   * The live agent of (client, service, user): its binding's, or a new
   * Helix-held agent when there is none or its agent was revoked (the next
   * authorization after a revocation gets a new DID).
   */
  async #agentFor(
    client: OAuthClientRow,
    resource: OAuthResourceRow,
    serviceUserRef: string,
    scopes: string[],
    requestId: string,
  ): Promise<{ agentDid: string; created: boolean }> {
    const now = new Date(this.#clock());
    const existing = await this.#repo.findLiveBinding(client.clientId, resource.serviceDid, serviceUserRef);
    if (existing) {
      if (await this.#options.agents.isActive(existing.agentDid)) return { agentDid: existing.agentDid, created: false };
      await this.#repo.retireBinding(existing.id, now);
      this.#audit({
        eventType: 'configuration.changed',
        action: { category: 'oauth', name: 'binding_retired' },
        outcome: 'succeeded',
        correlationId: requestId,
        actor: clientParty(client.clientId),
        resource: publicDid(existing.agentDid),
        details: { family: 'key', phase: 'configuration_changed', configurationDigest: digestText(JSON.stringify({ binding: existing.id, reason: 'agent_inactive' })) },
      });
    }
    const name = `${client.clientName} for ${resource.displayName}`.slice(0, MAX_AGENT_NAME_LENGTH);
    const agentDid = await this.#options.agents.create({ name, scopes, serviceDid: resource.serviceDid, clientId: client.clientId }, requestId);
    const binding = await this.#repo.createBinding({ id: randomToken(16), clientId: client.clientId, serviceDid: resource.serviceDid, serviceUserRef, agentDid });
    if (binding) {
      this.#audit({
        eventType: 'configuration.changed',
        action: { category: 'oauth', name: 'agent_bound' },
        outcome: 'succeeded',
        correlationId: requestId,
        actor: clientParty(client.clientId),
        resource: publicDid(agentDid),
        details: { family: 'key', phase: 'configuration_changed', configurationDigest: digestText(JSON.stringify({ binding: binding.id, serviceDid: resource.serviceDid })) },
      });
      return { agentDid, created: true };
    }
    // A concurrent first sign-in of the same user bound its agent first: use that one, and revoke ours.
    const winner = await this.#repo.findLiveBinding(client.clientId, resource.serviceDid, serviceUserRef);
    await this.#options.agents.revoke(agentDid, requestId);
    if (!winner) throw new OAuthError('server_error', 'The agent binding could not be stored', 500);
    return { agentDid: winner.agentDid, created: false };
  }

  /** `GET /oauth/authorize/consented?authorization=`: back from the consent page. */
  async completeConsent(
    input: { authorizationId: unknown; cookies: Readonly<Record<string, string | undefined>> },
    requestId: string,
  ): Promise<OAuthBrowserOutcome> {
    const opened = await this.#openRequest(input.authorizationId, input.cookies, 'logged_in');
    if ('kind' in opened) return opened;
    if (opened.consentRequestId === null) {
      return { kind: 'error', status: 409, error: 'invalid_request', description: 'Consent was not asked for yet; start again from the app' };
    }
    const resource = await this.#repo.findResource(opened.resourceId);
    if (!resource) return { kind: 'error', status: 404, error: 'invalid_request', description: 'This authorization request is unknown' };
    const consent = await this.#options.consent.state(opened.consentRequestId);
    if (consent.status === 'pending') {
      return { kind: 'error', status: 409, error: 'invalid_request', description: 'You have not answered the consent page yet' };
    }
    if (consent.status !== 'approved' || consent.consentId === undefined) {
      return this.#deny(opened, resource, consent.status === 'denied' ? 'The user declined' : 'Consent was not given in time', requestId);
    }
    return this.#issueCode(opened, resource, consent.consentId, requestId);
  }

  async #deny(row: OAuthAuthorizationRequestRow, resource: OAuthResourceRow, description: string, requestId: string): Promise<OAuthBrowserOutcome> {
    await this.#repo.transitionAuthorizationRequest(row.id, 'logged_in', { status: 'denied' });
    this.#audit({
      eventType: 'authorization.denied',
      action: { category: 'oauth', name: 'authorize_refused' },
      outcome: 'denied',
      correlationId: requestId,
      actor: row.agentDid === null ? clientParty(row.clientId) : publicDid(row.agentDid),
      resource: publicDid(resource.serviceDid),
      reason: { code: 'access_denied' },
      authorization: { source: 'grant', decision: 'denied', verificationCode: 'auth:helix-oauth' },
      details: { family: 'authorization', phase: 'denied' },
    });
    return { kind: 'redirect', url: this.#errorRedirect(row.redirectUri, 'access_denied', description, row.state) };
  }

  /** Turns an approved grant into a one-time code, superseding the agent's older grants at the service. */
  async #issueCode(row: OAuthAuthorizationRequestRow, resource: OAuthResourceRow, grantId: string, requestId: string): Promise<OAuthBrowserOutcome> {
    const grant = await this.#options.grants.find(grantId);
    const now = this.#clock();
    if (!grant || !grant.active || grant.validUntil.getTime() <= now || grant.agentDid !== row.agentDid || grant.serviceDid !== resource.serviceDid) {
      return this.#deny(row, resource, 'The consent grant is not usable', requestId);
    }
    // The user may have unticked scopes on the consent page.
    const scopes = row.scopes.filter((scope) => grant.scopes.includes(scope));
    if (scopes.length === 0) return this.#deny(row, resource, 'None of the requested scopes was allowed', requestId);
    const issued = await this.#repo.transitionAuthorizationRequest(row.id, 'logged_in', { status: 'code_issued' });
    if (!issued) return { kind: 'error', status: 410, error: 'invalid_request', description: 'This sign-in has already been completed; start again from the app' };
    for (const older of await this.#options.grants.liveGrants(grant.agentDid, resource.serviceDid)) {
      if (older.id === grant.id) continue;
      await this.#options.grants.revoke(older.id, 'superseded', requestId);
      await this.#repo.revokeFamiliesOfGrant(older.id, new Date(now), 'grant_superseded');
    }
    const code = randomToken();
    await this.#repo.createCode({
      codeHash: sha256(code),
      authorizationRequestId: row.id,
      clientId: row.clientId,
      resource: resource.resource,
      redirectUri: row.redirectUri,
      codeChallenge: row.codeChallenge,
      scopes,
      agentDid: grant.agentDid,
      grantId: grant.id,
      expiresAt: new Date(now + this.#codeTtl * 1000),
    });
    this.#audit({
      eventType: 'authorization.approved',
      action: { category: 'oauth', name: 'code_issued' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(grant.agentDid),
      resource: publicDid(resource.serviceDid),
      authorization: { source: 'grant', decision: 'allowed', grantRef: grant.id, scopeId: scopes.join(' ').slice(0, 256), verificationCode: 'auth:helix-oauth' },
      details: { family: 'authorization', phase: 'approved', grantRef: grant.id },
    });
    const url = new URL(row.redirectUri);
    url.searchParams.set('code', code);
    if (row.state !== null) url.searchParams.set('state', row.state);
    url.searchParams.set('iss', this.#issuer);
    return { kind: 'redirect', url: url.toString() };
  }

  // ------------------------------------------------------------ token endpoint

  /** `POST /oauth/token`. Throws `OAuthError` for every refusal. */
  async token(form: Record<string, unknown>, credentials: OAuthClientCredentials, requestId: string): Promise<OAuthTokenResponse> {
    const client = await this.authenticateClient(credentials);
    const grantType = single(form, 'grant_type');
    if (grantType === 'authorization_code') return this.#exchangeCode(form, client, requestId);
    if (grantType === 'refresh_token') return this.#refresh(form, client, requestId);
    if (typeof grantType !== 'string') throw new OAuthError('invalid_request', 'grant_type is required (once)');
    throw new OAuthError('unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
  }

  async #exchangeCode(form: Record<string, unknown>, client: OAuthClientRow, requestId: string): Promise<OAuthTokenResponse> {
    const code = single(form, 'code');
    const verifier = single(form, 'code_verifier');
    const redirectUri = single(form, 'redirect_uri');
    const resource = single(form, 'resource');
    if (typeof code !== 'string' || code.length === 0) throw new OAuthError('invalid_request', 'code is required (once)');
    if (typeof verifier !== 'string' || !PKCE_VERIFIER.test(verifier)) throw new OAuthError('invalid_request', 'code_verifier is required: 43 to 128 unreserved characters');
    if (typeof redirectUri !== 'string') throw new OAuthError('invalid_request', 'redirect_uri is required (once)');
    if (resource === null) throw new OAuthError('invalid_target', 'resource must be given at most once');
    const invalidGrant = (description: string): never => {
      throw new OAuthError('invalid_grant', description);
    };
    const now = new Date(this.#clock());
    const codeHash = sha256(code);
    const row = await this.#repo.consumeCode(codeHash, now);
    if (!row) {
      const used = await this.#repo.findCode(codeHash);
      if (used && used.usedAt !== null && used.clientId === client.clientId) {
        // RFC 6749 §4.1.2: a code used twice revokes what it gave.
        await this.#repo.revokeFamiliesOfGrant(used.grantId, now, 'code_reuse');
        this.#auditReplay(used.agentDid, used.grantId, 'code_reuse', requestId);
      }
      return invalidGrant('The code is unknown or was already used');
    }
    if (row.clientId !== client.clientId) invalidGrant('The code was issued to another client');
    if (row.expiresAt.getTime() <= now.getTime()) invalidGrant('The code has expired');
    if (row.redirectUri !== redirectUri) invalidGrant('redirect_uri differs from the authorization request');
    const derived = createHash('sha256').update(verifier).digest('base64url');
    if (derived !== row.codeChallenge) invalidGrant('code_verifier does not match the code challenge');
    if (resource !== undefined && canonicalResource(resource) !== row.resource) throw new OAuthError('invalid_target', 'resource differs from the authorization request');
    const live = await this.#liveContext(client.clientId, row.resource, row.agentDid, row.grantId);
    const familyId = randomToken(16);
    const refreshExpiresAt = new Date(Math.min(now.getTime() + this.#refreshTtlMs, live.grant.validUntil.getTime()));
    const response = await this.#issueTokens(client, live, row.scopes, familyId, refreshExpiresAt, row.scopes);
    this.#audit({
      eventType: 'session.established',
      action: { category: 'oauth', name: 'token_issued' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(row.agentDid),
      resource: publicDid(live.resource.serviceDid),
      authorization: { source: 'grant', decision: 'allowed', grantRef: row.grantId, scopeId: row.scopes.join(' ').slice(0, 256), verificationCode: 'auth:helix-oauth' },
      details: { family: 'session', phase: 'established' },
    });
    return response;
  }

  async #refresh(form: Record<string, unknown>, client: OAuthClientRow, requestId: string): Promise<OAuthTokenResponse> {
    const token = single(form, 'refresh_token');
    const scopeParam = single(form, 'scope');
    const resource = single(form, 'resource');
    if (typeof token !== 'string' || token.length === 0) throw new OAuthError('invalid_request', 'refresh_token is required (once)');
    if (scopeParam === null) throw new OAuthError('invalid_scope', 'scope must be given at most once');
    if (resource === null) throw new OAuthError('invalid_target', 'resource must be given at most once');
    const invalidGrant = (description: string): never => {
      throw new OAuthError('invalid_grant', description);
    };
    const now = new Date(this.#clock());
    const tokenHash = sha256(token);
    const row = await this.#repo.findRefreshToken(tokenHash);
    if (!row || row.clientId !== client.clientId) return invalidGrant('The refresh token is unknown');
    if (row.revokedAt !== null) invalidGrant('The refresh token was revoked');
    if (row.rotatedAt !== null) return this.#refreshReused(row.familyId, row.agentDid, row.grantId, requestId);
    if (row.expiresAt.getTime() <= now.getTime()) invalidGrant('The refresh token has expired; sign in again');
    if (resource !== undefined && canonicalResource(resource) !== row.resource) throw new OAuthError('invalid_target', 'resource differs from the original grant');
    let scopes = row.scopes;
    if (scopeParam !== undefined) {
      const asked = parseScopeParameter(scopeParam);
      if (asked === undefined || asked.some((scope) => !row.scopes.includes(scope))) {
        throw new OAuthError('invalid_scope', 'scope may only narrow the scopes originally granted');
      }
      scopes = asked;
    }
    const live = await this.#liveContext(client.clientId, row.resource, row.agentDid, row.grantId, row.familyId);
    if (!(await this.#repo.rotateRefreshToken(tokenHash, now))) {
      // Another request rotated it first: one of the two holds a copy it should not.
      return this.#refreshReused(row.familyId, row.agentDid, row.grantId, requestId);
    }
    const response = await this.#issueTokens(client, live, scopes, row.familyId, row.expiresAt, row.scopes);
    this.#audit({
      eventType: 'grant.used',
      action: { category: 'oauth', name: 'token_refreshed' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: publicDid(row.agentDid),
      resource: publicDid(live.resource.serviceDid),
      authorization: { source: 'grant', decision: 'allowed', grantRef: row.grantId, scopeId: scopes.join(' ').slice(0, 256), verificationCode: 'auth:helix-oauth' },
      details: { family: 'authorization', phase: 'grant_used', grantRef: row.grantId },
    });
    return response;
  }

  async #refreshReused(familyId: string, agentDid: string, grantId: string, requestId: string): Promise<never> {
    await this.#repo.revokeFamily(familyId, new Date(this.#clock()), 'refresh_reuse');
    this.#auditReplay(agentDid, grantId, 'refresh_reuse', requestId);
    throw new OAuthError('invalid_grant', 'The refresh token was already used; every token of this sign-in is now revoked');
  }

  #auditReplay(agentDid: string, grantId: string, reasonCode: string, requestId: string): void {
    this.#audit({
      eventType: 'session.replay_rejected',
      action: { category: 'oauth', name: reasonCode },
      outcome: 'denied',
      correlationId: requestId,
      actor: publicDid(agentDid),
      reason: { code: reasonCode },
      authorization: { source: 'grant', decision: 'denied', grantRef: grantId, verificationCode: 'auth:helix-oauth' },
      details: { family: 'session', phase: 'replay_rejected', reasonCode },
    });
  }

  /**
   * What a token for (client, resource, agent, grant) still stands on, each
   * checked now: the resource registration, the binding, the agent, the
   * grant, the service and (for a refresh) the token family.
   */
  async #liveContext(
    clientId: string,
    resourceUrl: string,
    agentDid: string,
    grantId: string,
    familyId?: string,
  ): Promise<LiveContext> {
    const invalidGrant = (description: string): never => {
      throw new OAuthError('invalid_grant', description);
    };
    if (familyId !== undefined && (await this.#repo.isFamilyRevoked(familyId))) invalidGrant('This sign-in was revoked');
    const resource = await this.#repo.findLiveResource(resourceUrl);
    if (!resource) return invalidGrant('The MCP server is no longer registered');
    const binding = (await this.#repo.listLiveBindingsOfAgent(agentDid)).find((row) => row.clientId === clientId && row.serviceDid === resource.serviceDid);
    if (!binding) return invalidGrant('The agent was disconnected; sign in again');
    if (!(await this.#options.agents.isActive(agentDid))) invalidGrant('The agent was revoked; sign in again');
    const grant = await this.#options.grants.find(grantId);
    if (!grant || !grant.active || grant.validUntil.getTime() <= this.#clock()) return invalidGrant('The consent grant ended; sign in again');
    if (this.#options.serviceOf !== undefined && (await this.#options.serviceOf(resource.serviceDid)) === undefined) {
      invalidGrant('The service is no longer available');
    }
    return { resource, binding, grant };
  }

  async #issueTokens(
    client: OAuthClientRow,
    live: LiveContext,
    scopes: string[],
    familyId: string,
    refreshExpiresAt: Date,
    familyScopes: string[],
  ): Promise<OAuthTokenResponse> {
    const now = this.#clock();
    const iat = seconds(now);
    const exp = Math.min(iat + this.#accessTtl, seconds(live.grant.validUntil.getTime()));
    const claims: OAuthAccessTokenClaims = {
      iss: this.#issuer,
      aud: live.resource.resource,
      sub: live.binding.serviceUserRef,
      act: { sub: live.binding.agentDid },
      client_id: client.clientId,
      scope: scopes.join(' '),
      helix_grant: live.grant.id,
      helix_service: live.resource.serviceDid,
      sid: familyId,
      iat,
      nbf: iat,
      exp,
      jti: randomToken(16),
    };
    const accessToken = await signJws(claims as unknown as Record<string, unknown>, this.#options.signingKey.signer, { header: { typ: OAUTH_ACCESS_TOKEN_TYP } });
    const response: OAuthTokenResponse = { access_token: accessToken, token_type: 'Bearer', expires_in: exp - iat, scope: claims.scope };
    if (client.grantTypes.includes('refresh_token')) {
      const refreshToken = randomToken();
      await this.#repo.createRefreshToken({
        tokenHash: sha256(refreshToken),
        familyId,
        clientId: client.clientId,
        resource: live.resource.resource,
        agentDid: live.binding.agentDid,
        grantId: live.grant.id,
        scopes: familyScopes,
        expiresAt: refreshExpiresAt,
      });
      response.refresh_token = refreshToken;
    }
    return response;
  }

  // ------------------------------------------------------------ revocation and introspection

  /**
   * `POST /oauth/revoke` (RFC 7009): a refresh token or an access token of
   * this client ends its whole sign-in (the token family). Unknown tokens
   * are ignored, as the RFC asks; only client authentication can fail.
   */
  async revoke(form: Record<string, unknown>, credentials: OAuthClientCredentials, requestId: string): Promise<void> {
    const client = await this.authenticateClient(credentials);
    const token = single(form, 'token');
    if (typeof token !== 'string' || token.length === 0) throw new OAuthError('invalid_request', 'token is required (once)');
    const now = new Date(this.#clock());
    let family: { familyId: string; agentDid: string } | undefined;
    const refresh = await this.#repo.findRefreshToken(sha256(token));
    if (refresh && refresh.clientId === client.clientId) {
      family = { familyId: refresh.familyId, agentDid: refresh.agentDid };
    } else {
      const claims = this.verifyAccessToken(token, { ignoreExpiry: true });
      if (claims !== undefined && claims.client_id === client.clientId) family = { familyId: claims.sid, agentDid: claims.act.sub };
    }
    if (family === undefined) return;
    await this.#repo.revokeFamily(family.familyId, now, 'client_revoked');
    this.#audit({
      eventType: 'session.expired',
      action: { category: 'oauth', name: 'token_revoked' },
      outcome: 'succeeded',
      correlationId: requestId,
      actor: clientParty(client.clientId),
      resource: publicDid(family.agentDid),
      details: { family: 'session', phase: 'expired', reasonCode: 'token_revoked' },
    });
  }

  /**
   * The claims of an access token this server signed (with the current or a
   * retired key), when its signature, `typ`, issuer and times hold; else
   * undefined. Revocation is not checked here.
   */
  verifyAccessToken(token: string, options: { ignoreExpiry?: boolean } = {}): OAuthAccessTokenClaims | undefined {
    // Checked the way an MCP server's middleware checks it, against the JWKS by kid: the kid names the
    // signing key's DID, while iss is this server's URL (core's verifyJws would require them to match).
    let payload: unknown;
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return undefined;
      const [encodedHeader, encodedPayload, signature] = parts as [string, string, string];
      const header = readJwsHeader(token);
      if (header.alg !== 'EdDSA' || header.typ !== OAUTH_ACCESS_TOKEN_TYP || 'crit' in header) return undefined;
      const key = this.jwks().keys.find((jwk) => jwk.kid === header.kid);
      if (key === undefined) return undefined;
      const publicKey = createPublicKey({ key: { kty: key.kty, crv: key.crv, x: key.x }, format: 'jwk' });
      if (!verifySignature(null, Buffer.from(`${encodedHeader}.${encodedPayload}`), publicKey, Buffer.from(signature, 'base64url'))) return undefined;
      payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
    } catch {
      return undefined;
    }
    if (!isRecord(payload)) return undefined;
    const claims = payload as Partial<OAuthAccessTokenClaims>;
    if (claims.iss !== this.#issuer || typeof claims.exp !== 'number' || typeof claims.sid !== 'string' || typeof claims.client_id !== 'string') return undefined;
    if (!isRecord(claims.act) || typeof claims.act.sub !== 'string' || typeof claims.aud !== 'string' || typeof claims.helix_grant !== 'string') return undefined;
    const now = seconds(this.#clock());
    if (!options.ignoreExpiry && (claims.exp <= now || (typeof claims.nbf === 'number' && claims.nbf > now + 60))) return undefined;
    return claims as OAuthAccessTokenClaims;
  }

  /**
   * `POST /oauth/introspect` (RFC 7662) for the service `callerServiceDid`
   * (authenticated by the route's hook): active only for a token of that
   * service's own resources that still stands on a live grant, agent and
   * binding.
   */
  async introspect(form: Record<string, unknown>, callerServiceDid: string): Promise<OAuthIntrospection> {
    const token = single(form, 'token');
    if (typeof token !== 'string' || token.length === 0) throw new OAuthError('invalid_request', 'token is required (once)');
    const inactive: OAuthIntrospection = { active: false };
    const claims = this.verifyAccessToken(token);
    if (claims !== undefined) {
      const live = await this.#liveOrUndefined(claims.client_id, claims.aud, claims.act.sub, claims.helix_grant, claims.sid);
      if (live === undefined || live.resource.serviceDid !== callerServiceDid) return inactive;
      return {
        active: true,
        token_type: 'Bearer',
        scope: claims.scope,
        client_id: claims.client_id,
        sub: claims.sub,
        aud: claims.aud,
        iss: claims.iss,
        exp: claims.exp,
        iat: claims.iat,
        act: { sub: claims.act.sub },
        helix_grant: claims.helix_grant,
        helix_service: claims.helix_service,
      };
    }
    const refresh = await this.#repo.findRefreshToken(sha256(token));
    if (!refresh || refresh.rotatedAt !== null || refresh.revokedAt !== null || refresh.expiresAt.getTime() <= this.#clock()) return inactive;
    const live = await this.#liveOrUndefined(refresh.clientId, refresh.resource, refresh.agentDid, refresh.grantId, refresh.familyId);
    if (live === undefined || live.resource.serviceDid !== callerServiceDid) return inactive;
    return {
      active: true,
      token_type: 'refresh_token',
      scope: refresh.scopes.join(' '),
      client_id: refresh.clientId,
      sub: live.binding.serviceUserRef,
      aud: refresh.resource,
      iss: this.#issuer,
      exp: seconds(refresh.expiresAt.getTime()),
      iat: seconds(refresh.createdAt.getTime()),
      act: { sub: refresh.agentDid },
      helix_grant: refresh.grantId,
      helix_service: live.resource.serviceDid,
    };
  }

  async #liveOrUndefined(
    clientId: string,
    resourceUrl: string,
    agentDid: string,
    grantId: string,
    familyId: string,
  ): Promise<LiveContext | undefined> {
    try {
      return await this.#liveContext(clientId, resourceUrl, agentDid, grantId, familyId);
    } catch (error) {
      if (error instanceof OAuthError) return undefined;
      throw error;
    }
  }

  // ------------------------------------------------------------ housekeeping

  /** Expires unanswered authorization requests and disables idle clients; what it did. */
  async sweep(): Promise<{ expiredAuthorizations: number; disabledClients: number }> {
    const now = this.#clock();
    const expiredAuthorizations = await this.#repo.expireAuthorizationRequests(new Date(now));
    const disabledClients =
      this.#clientIdleDays > 0 ? await this.#repo.disableIdleClients(new Date(now - this.#clientIdleDays * 86_400_000), new Date(now)) : 0;
    return { expiredAuthorizations, disabledClients };
  }

  /** Runs `sweep` every `intervalMs` until `stopSweeping` (a second start is ignored; the timer never holds the process open). */
  startSweeping(intervalMs: number): void {
    if (this.#sweepTimer !== undefined) return;
    this.#sweepTimer = setInterval(() => {
      this.sweep().catch((error: unknown) => console.error('OAUTH_SWEEP_FAILED', error instanceof Error ? error.message : String(error)));
    }, intervalMs);
    this.#sweepTimer.unref?.();
  }

  stopSweeping(): void {
    if (this.#sweepTimer !== undefined) clearInterval(this.#sweepTimer);
    this.#sweepTimer = undefined;
  }
}

/**
 * Signs a login assertion as a provider does (its SDK helper's twin): the
 * provider's user `serviceUserId` signed in for authorization
 * `authorizationId`, valid `lifetimeSeconds` (at most 120).
 */
export async function signOAuthLoginAssertion(
  signer: Signer,
  input: { authorizationId: string; serviceUserId: string; audience: string; lifetimeSeconds?: number | undefined },
  now: number = Date.now(),
): Promise<string> {
  const lifetime = Math.min(input.lifetimeSeconds ?? OAUTH_LOGIN_MAX_SECONDS, OAUTH_LOGIN_MAX_SECONDS);
  const iat = Math.floor(now / 1000);
  return signRequest(
    { authorizationId: input.authorizationId, serviceUserId: input.serviceUserId, exp: iat + lifetime },
    signer,
    OAUTH_LOGIN_TYP,
    input.audience,
    now,
  );
}
