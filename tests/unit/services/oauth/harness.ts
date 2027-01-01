// Copyright 2026 DgVerse LLP
// An in-memory world for the OAuth authorization server: the real service and repository (memory driver), real
// keys and signatures, and small fakes for the ports it reaches custody, grants and consent through.
import { createHash } from 'node:crypto';
import {
  EnvSigner,
  derivePublicKey,
  didKeyDocument,
  publicKeyToMultibase,
  type DIDDocument,
  type DidResolver,
  type Signer,
} from '../../../../src/core/index.js';
import { OAuthRepository } from '../../../../src/repositories/oauth.repository.js';
import { createOAuthSigningKey } from '../../../../src/services/oauth/oauth-keys.js';
import {
  OAuthService,
  signOAuthLoginAssertion,
  type OAuthAgentPort,
  type OAuthAuthorizeOutcome,
  type OAuthBrowserOutcome,
  type OAuthConsentPort,
  type OAuthGrantPort,
  type OAuthGrantView,
  type OAuthHostedConsentInput,
  type OAuthServiceOptions,
} from '../../../../src/services/oauth/oauth.service.js';
import { TestAuditTrail } from '../../../utils/TestAuditTrail.js';
import { testDidDocument } from '../../../utils/didDocuments.js';

export const API = 'https://api.helix.test';
export const MCP = 'https://mcp.shop.example/mcp';
export const LOGIN = 'https://shop.example/login';
export const REDIRECT = 'http://127.0.0.1:7777/callback';

function keyed(hex: string, did: string): { did: string; signer: Signer; publicKey: string } {
  const publicKey = derivePublicKey(hex);
  return { did, publicKey, signer: new EnvSigner({ did, kid: 'key-1', envVar: 'K', env: { K: hex } }) };
}

export const SERVICE = keyed('3'.repeat(64), 'did:web:shop.example:services:aa11');
export const OTHER_SERVICE = keyed('4'.repeat(64), 'did:web:air.example:services:bb22');

export const verifierFor = (challenge: string): string => createHash('sha256').update(challenge).digest('base64url');
export const VERIFIER = 'v'.repeat(43);
export const CHALLENGE = verifierFor(VERIFIER);

interface ConsentRecord {
  input: OAuthHostedConsentInput;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  consentId?: string;
}

export interface WorldOptions {
  service?: Partial<OAuthServiceOptions>;
  /** Services this deployment knows; default both test services. */
  knownServices?: string[];
}

export function oauthWorld(options: WorldOptions = {}) {
  let now = Date.UTC(2026, 11, 16, 12, 0, 0);
  const clock = (): number => now;
  const documents: Record<string, DIDDocument> = {};
  for (const party of [SERVICE, OTHER_SERVICE]) documents[party.did] = testDidDocument(party.did, party.publicKey);
  const resolveDid = (async (did: string) => (did.startsWith('did:key:') ? didKeyDocument(did) : (documents[did] ?? null))) as unknown as DidResolver;
  const repo = new OAuthRepository();
  const audit = new TestAuditTrail({ clock });

  // Custody: Helix-held agents.
  const agents = new Map<string, { active: boolean; scopes: Set<string>; serviceDid: string; clientId: string }>();
  let agentCount = 0;
  const agentPort: OAuthAgentPort = {
    async create(input) {
      agentCount += 1;
      const did = `did:web:helix.example:agents:${agentCount.toString(16).padStart(4, '0')}`;
      agents.set(did, { active: true, scopes: new Set(input.scopes), serviceDid: input.serviceDid, clientId: input.clientId });
      return did;
    },
    async ensureScopes(agentDid, scopes) {
      for (const scope of scopes) agents.get(agentDid)!.scopes.add(scope);
    },
    async isActive(agentDid) {
      return agents.get(agentDid)?.active === true;
    },
    async revoke(agentDid) {
      const agent = agents.get(agentDid);
      if (agent) agent.active = false;
    },
  };

  // Grants: the user's root delegations.
  const grants = new Map<string, OAuthGrantView>();
  let grantCount = 0;
  const grantPort: OAuthGrantPort = {
    async find(id) {
      return grants.get(id);
    },
    async liveGrants(agentDid, serviceDid) {
      return [...grants.values()].filter((grant) => grant.agentDid === agentDid && grant.serviceDid === serviceDid && grant.active && grant.validUntil.getTime() > now);
    },
    async revoke(id) {
      const grant = grants.get(id);
      if (grant) grant.active = false;
    },
  };
  const issueGrant = (agentDid: string, serviceDid: string, scopes: string[], validUntil: Date): OAuthGrantView => {
    grantCount += 1;
    const grant = { id: `urn:uuid:grant-${grantCount}`, agentDid, serviceDid, scopes: [...scopes], validUntil, active: true };
    grants.set(grant.id, grant);
    return grant;
  };

  // Consent: answers at once with a covering live grant, else waits for `decide`.
  const consents = new Map<string, ConsentRecord>();
  let consentCount = 0;
  const consentPort: OAuthConsentPort = {
    async createHostedRequest(input) {
      consentCount += 1;
      const id = `consent-${consentCount}`;
      const covering = [...grants.values()].find(
        (grant) =>
          grant.agentDid === input.agentDid &&
          grant.serviceDid === input.serviceDid &&
          grant.active &&
          grant.validUntil.getTime() > now &&
          input.scopes.every((scope) => grant.scopes.includes(scope)),
      );
      const record: ConsentRecord = covering ? { input, status: 'approved', consentId: covering.id } : { input, status: 'pending' };
      consents.set(id, record);
      return { id, status: record.status === 'approved' ? 'approved' : 'pending', ...(covering ? { consentId: covering.id } : {}) };
    },
    async state(id) {
      const record = consents.get(id);
      if (!record) throw new Error(`no consent ${id}`);
      return { status: record.status, ...(record.consentId === undefined ? {} : { consentId: record.consentId }) };
    },
  };
  /** The user's answer on the consent page: approve (optionally fewer scopes) or deny. */
  const decide = (id: string, answer: 'approve' | 'deny', scopes?: string[]): OAuthGrantView | undefined => {
    const record = consents.get(id)!;
    if (answer === 'deny') {
      record.status = 'denied';
      return undefined;
    }
    const grant = issueGrant(record.input.agentDid, record.input.serviceDid, scopes ?? record.input.scopes, record.input.validUntil);
    record.status = 'approved';
    record.consentId = grant.id;
    return grant;
  };

  const known = new Set(options.knownServices ?? [SERVICE.did, OTHER_SERVICE.did]);
  const signingKey = createOAuthSigningKey({
    NODE_ENV: 'test',
    HELIX_SIGNING_KEY: '1'.repeat(64),
    AUDIT_RECORDER_SIGNING_KEY: '2'.repeat(64),
    HELIX_OAUTH_SIGNING_KEY: '9'.repeat(64),
    HELIX_OAUTH_SIGNER_DID: undefined,
    HELIX_OAUTH_SIGNING_KID: undefined,
    HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: undefined,
  });
  const service = new OAuthService({
    repo,
    signingKey,
    issuer: `${API}/`,
    resolveDid,
    agents: agentPort,
    grants: grantPort,
    consent: consentPort,
    serviceOf: async (did) => (known.has(did) ? { name: did === SERVICE.did ? 'Shop' : 'Air' } : undefined),
    audit,
    clock,
    ...options.service,
  });

  /** Registers a public client (as MCP clients do), with refresh tokens unless told otherwise. */
  const registerClient = async (overrides: Record<string, unknown> = {}) =>
    service.registerClient(
      { client_name: 'Claude Desktop', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], ...overrides },
      'req-register',
    );

  const registerResource = async (overrides: Record<string, unknown> = {}, serviceDid = SERVICE.did) =>
    service.createResource(serviceDid, { resource: MCP, loginUrl: LOGIN, displayName: 'Shop orders', scopes: ['orders:read', 'orders:refund'], defaultScopes: ['orders:read'], ...overrides }, 'req-resource');

  const authorizeQuery = (clientId: string, overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    resource: MCP,
    scope: 'orders:read',
    state: 'xyz',
    ...overrides,
  });

  const login = async (
    started: Extract<OAuthAuthorizeOutcome, { kind: 'login' }>,
    userId = 'user-42',
    overrides: { signer?: Signer; audience?: string; lifetimeSeconds?: number; at?: number; authorizationId?: string; cookies?: Record<string, string | undefined> } = {},
  ): Promise<OAuthBrowserOutcome> => {
    const assertion = await signOAuthLoginAssertion(
      overrides.signer ?? SERVICE.signer,
      {
        authorizationId: overrides.authorizationId ?? started.authorizationId,
        serviceUserId: userId,
        audience: overrides.audience ?? service.endpoints.login,
        ...(overrides.lifetimeSeconds === undefined ? {} : { lifetimeSeconds: overrides.lifetimeSeconds }),
      },
      overrides.at ?? now,
    );
    return service.completeLogin({ assertion, cookies: overrides.cookies ?? { [started.cookieName]: started.browserToken } }, 'req-login');
  };

  const consented = (started: Extract<OAuthAuthorizeOutcome, { kind: 'login' }>, cookies?: Record<string, string | undefined>) =>
    service.completeConsent({ authorizationId: started.authorizationId, cookies: cookies ?? { [started.cookieName]: started.browserToken } }, 'req-consented');

  const codeOf = (outcome: OAuthBrowserOutcome): string => {
    if (outcome.kind !== 'redirect') throw new Error(`expected a redirect, got ${JSON.stringify(outcome)}`);
    const code = new URL(outcome.url).searchParams.get('code');
    if (code === null) throw new Error(`no code in ${outcome.url}`);
    return code;
  };

  const startAuthorization = async (clientId: string, overrides: Record<string, unknown> = {}) => {
    const started = await service.authorize(authorizeQuery(clientId, overrides), 'req-authorize');
    if (started.kind !== 'login') throw new Error(`expected login, got ${JSON.stringify(started)}`);
    return started;
  };

  /** One full first sign-in: authorize, login, approve, back to the client, code for tokens. */
  const signIn = async (clientId: string, options: { userId?: string; scope?: string; approve?: string[] } = {}) => {
    const started = await startAuthorization(clientId, options.scope === undefined ? {} : { scope: options.scope });
    let outcome = await login(started, options.userId);
    if (outcome.kind === 'consent') {
      decide(outcome.consentRequestId, 'approve', options.approve);
      outcome = await consented(started);
    }
    const code = codeOf(outcome);
    const tokens = await service.token(
      { grant_type: 'authorization_code', code, code_verifier: VERIFIER, redirect_uri: REDIRECT, resource: MCP },
      { clientId, method: 'none' },
      'req-token',
    );
    return { started, code, tokens };
  };

  return {
    service,
    repo,
    audit,
    agents,
    grants,
    consents,
    decide,
    issueGrant,
    signingKey,
    known,
    registerClient,
    registerResource,
    authorizeQuery,
    startAuthorization,
    login,
    consented,
    codeOf,
    signIn,
    advance: (ms: number) => {
      now += ms;
    },
    now: () => now,
  };
}

export type OAuthWorld = ReturnType<typeof oauthWorld>;

/** The JSON claims of a compact JWS, unverified. */
export const claimsOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));
export const headerOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[0]!, 'base64url').toString('utf8'));
export { publicKeyToMultibase };
