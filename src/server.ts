// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0
import './loadEnv.js';
import crypto from 'node:crypto';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import pg from 'pg';
import { Redis } from 'ioredis';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '@prisma/client';
import {
  EnvSigner,
  buildDIDDocument,
  resolveDID as resolveDIDCore,
  type DidResolver,
  type Signer,
  derivePublicKey,
  generateKeyPair,
  loadConfigFromEnv,
  resolveDidMethod,
  type DIDDocument,
} from './core/index.js';

import { errorHandler } from './middleware/errorHandler.js';
import { createApiAudit, createApiAuditStorage } from './audit/index.js';
import { createHederaClient } from './hedera/createHederaClient.js';
import { DidRepository } from './repositories/did.repository.js';
import { VcRepository } from './repositories/vc.repository.js';
import { AgentRepository } from './repositories/agent.repository.js';
import { DidKeyRepository } from './repositories/did-key.repository.js';
import { ServiceRepository } from './repositories/service.repository.js';
import { AesGcmKeyCustody } from './services/key-custody/key-custody.js';
import { createDidCache, createStatusListCache } from './cache/cacheFactory.js';
import { extractEd25519PublicKeyHexFromDIDDocument } from './services/did/publicKey.js';
import { DIDService } from './services/did/did.service.js';
import { VCService } from './services/vc/vc.service.js';
import { AgentService } from './services/agent/agent.service.js';
import { CredentialService } from './services/credentials/credential.service.js';
import { StatusListPublisher, StatusListService } from './services/status-lists/status-list.service.js';
import { RevocationService } from './services/revocation/revocation.service.js';
import { publicDidResolver } from './services/revocation/public-resolver.js';
import { RedisSignalBus, RevocationSignalPublisher, type RedisPubSubLike } from './services/revocation/signal-publisher.js';
import { ServiceProviderService } from './services/service-provider/service-provider.service.js';
import didRoutes from './routes/did/index.js';
import didWebRoutes from './routes/did-web/index.js';
import vcRoutes from './routes/vc/index.js';
import statusListRoutes from './routes/status-list/index.js';
import revocationRoutes from './routes/revocations/index.js';
import eventRoutes from './routes/events/index.js';
import verifyRoutes from './routes/verify/index.js';
import agentRoutes, { enrollmentOnboardingHandler } from './routes/agent/index.js';
import entityCardRoutes from './routes/entity-card/index.js';
import { credentialCardDetails, createEntityCardSource } from './services/entity-card/entity-card.source.js';
import auditLogRoutes from './routes/audit-log/index.js';
import auditRoutes from './routes/audit/index.js';
import sessionRoutes from './routes/sessions/index.js';
import serviceProviderRoutes from './routes/service-provider/index.js';
import type { RedisLike } from './cache/RedisCache.js';
import { SqliteStore } from './storage/sqlite.js';
import { CustodyRepository, WrappedKeyRepository } from './repositories/custody.repository.js';
import { DbKeyStore, resolveKeyEncryptionKey } from './services/custody/db-key-store.js';
import { CustodyService } from './services/custody/custody.service.js';
import { CustodyRecheckScheduler, custodyRecheckSettings } from './services/custody/custody-recheck.js';
import custodyRoutes from './routes/custody/index.js';
import { ConsentRepository } from './repositories/consent.repository.js';
import { UserKeyService, userKeyGrantsFrom } from './services/consent/user-key.service.js';
import { ConsentService } from './services/consent/consent.service.js';
import { consentAgentName, consentAgentScopes, consentServiceDirectory } from './services/consent/directory.js';
import consentRoutes from './routes/consent/index.js';
import { OAuthRepository } from './repositories/oauth.repository.js';
import { OAuthService } from './services/oauth/oauth.service.js';
import { createOAuthSigningKey } from './services/oauth/oauth-keys.js';
import { oauthAgentPort, oauthConsentPort, oauthGrantPort } from './services/oauth/oauth-adapters.js';
import oauthAuthorizationServerRoutes from './routes/oauth/index.js';

const config = loadConfigFromEnv();
const storageAdapter =
  (config as unknown as { HELIX_STORAGE_ADAPTER?: 'sqlite' | 'postgres' }).HELIX_STORAGE_ADAPTER ??
  'postgres';
const cacheAdapter =
  (config as unknown as { HELIX_CACHE_ADAPTER?: 'memory' | 'redis' }).HELIX_CACHE_ADAPTER ??
  'memory';
const usingPostgres = storageAdapter === 'postgres';
const usingSqlite = storageAdapter === 'sqlite';
const apiPackageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const configuredSqlitePath =
  (config as unknown as { HELIX_SQLITE_PATH?: string }).HELIX_SQLITE_PATH ?? 'data/helixid.sqlite';
const sqlitePath = isAbsolute(configuredSqlitePath)
  ? configuredSqlitePath
  : resolve(apiPackageDir, configuredSqlitePath);
const databaseName = getDatabaseName(config.DATABASE_URL);

if (usingPostgres && config.NODE_ENV !== 'test' && /test/i.test(databaseName)) {
  throw new Error(
    `Refusing to start ${config.NODE_ENV} API against test database '${databaseName}'. ` +
      'Set DATABASE_URL to the working database or run with NODE_ENV=test intentionally.',
  );
}

const pool = usingPostgres ? new pg.Pool({ connectionString: config.DATABASE_URL }) : null;
const adapter = pool ? new PrismaPg(pool) : null;
const prisma = adapter ? new PrismaClient({ adapter }) : undefined;
const sqlite = usingSqlite ? new SqliteStore(sqlitePath) : undefined;

const redis: RedisLike | null =
  cacheAdapter === 'redis' && config.CACHE_L2_ENABLED && config.REDIS_URL
    ? new Redis(config.REDIS_URL)
    : null;

// A-2: every audit event enters through the authoritative recorder.
const auditDeps = { pool, sqlite };
const audit = createApiAudit(config, createApiAuditStorage(auditDeps), { deps: auditDeps, baseDir: apiPackageDir });
// Opens every known ledger: a journal behind the restore witness, or a new
// recorder key, opens a successor epoch here, before any request is served.
await audit.recorder.start();
const auditTrail = audit.trail;
const didRepository = new DidRepository(prisma, sqlite);
const vcRepository = new VcRepository(prisma, sqlite);
const agentRepository = new AgentRepository(prisma, sqlite);
const didKeyRepository = new DidKeyRepository(prisma, sqlite);
const serviceRepository = new ServiceRepository(prisma, sqlite);

await ensureIssuerDidCached();

const didMethod = resolveDidMethod(process.env);
const hederaClient = await createHederaClient(config);
const didCache = createDidCache<DIDDocument>(config, redis);
const statusListCache = createStatusListCache<string>(config, redis);
const jwtSessionKeyPair = generateKeyPair();

const didService = new DIDService(
  didRepository,
  hederaClient,
  auditTrail,
  didCache,
  config.DID_CACHE_L1_TTL_SECONDS,
  didMethod,
  config.DID_DOMAIN,
);
const vcService = new VCService(
  vcRepository,
  didService,
  auditTrail,
  config.HELIX_SIGNING_KEY,
  config.HELIX_ISSUER_DID,
  config.API_BASE_URL,
  statusListCache,
  config.STATUS_LIST_CACHE_L1_TTL_SECONDS,
);
// The legacy onboarding route (POST /v1/onboard) generates each agent's
// private key here and holds it encrypted with this one shared master key
// (agents made through the custody routes choose a Helix-held key or their
// own, and keep it in the KeyStore instead). Unset
// in dev falls back to a random per-process key (fine for local dev; means
// encrypted DidKey rows don't survive a restart in that mode) — same
// pattern as HOSTED_ACCESS_TOKEN_SECRET below it.
const agentKeyEncryptionKey = config.HOSTED_KEY_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString('hex');
const keyCustody = new AesGcmKeyCustody(agentKeyEncryptionKey);
// KYA-OS story F-1: identity, attestations and hops. The Helix issuer signs
// through an EnvSigner (the key stays in HELIX_SIGNING_KEY); custodial keys
// sign through the key custody. Copies land in the vcs table for the console.
const helixSigner = new EnvSigner({ did: config.HELIX_ISSUER_DID });
// Public DID resolution: the keys of revokers and of issuers that sign their own lists.
const resolvePublicDid: DidResolver = publicDidResolver(resolveDIDCore);
// KYA-OS story L3-C: one signed Bitstring Status List v1.0 per issuer DID, signed through that issuer's Signer.
const statusListPublisher: StatusListPublisher = new StatusListPublisher({
  repo: vcRepository,
  helixIssuerDid: config.HELIX_ISSUER_DID,
  apiBaseUrl: config.API_BASE_URL,
  // The Helix issuer, or a key Helix holds (KeyStore, rule 8); undefined for a self-custody issuer, who signs its own list.
  signerFor: async (did): Promise<Signer | undefined> => {
    // KYA-OS story L3-H: a user's did:key signs its own list through the KeyStore while its key lives.
    const userKeySigner = await userKeyService.statusListSignerFor(did);
    if (userKeySigner !== undefined) return userKeySigner;
    try {
      return await credentialService.signerFor(did);
    } catch {
      return undefined;
    }
  },
  resolveDid: resolvePublicDid,
  listTtlSeconds: config.STATUS_LIST_TTL_SECONDS,
  refreshBeforeSeconds: config.STATUS_LIST_REFRESH_BEFORE_SECONDS,
  signedCache: statusListCache,
  audit: auditTrail,
});
const statusListService: StatusListService = new StatusListService({ publisher: statusListPublisher, repo: vcRepository, audit: auditTrail });
const credentialService: CredentialService = new CredentialService(
  vcRepository,
  statusListService,
  didService,
  helixSigner,
  didKeyRepository,
  keyCustody,
  auditTrail,
);
// One SET per revocation, signed by the Helix issuer; across instances through Redis pub/sub when Redis is configured.
const revocationSignals = new RevocationSignalPublisher({
  signer: helixSigner,
  ...(redis && config.REDIS_URL
    ? { bus: new RedisSignalBus({ publisher: new Redis(config.REDIS_URL) as unknown as RedisPubSubLike, subscriber: new Redis(config.REDIS_URL) as unknown as RedisPubSubLike }) }
    : {}),
  webhooks: (config.REVOCATION_WEBHOOK_URLS ?? '').split(',').map((url) => url.trim()).filter((url) => url.length > 0),
  audit: auditTrail,
});
statusListService.setSignals(revocationSignals);
statusListPublisher.startRefresh();
const revocationService = new RevocationService({
  repo: vcRepository,
  statusLists: statusListService,
  resolveDid: resolvePublicDid,
  audience: `${config.API_BASE_URL}/v1/revocations`,
});
const agentService = new AgentService(
  agentRepository,
  didService,
  vcService,
  auditTrail,
  didKeyRepository,
  keyCustody,
  credentialService,
);

// Services are custodial too: same master key and custody object as agents.
const serviceProviderService = new ServiceProviderService(
  didService,
  vcService,
  serviceRepository,
  didKeyRepository,
  keyCustody,
  auditTrail,
);

// KYA-OS story F-3: custody preference. Helix-held keys live in the DbKeyStore
// (wrapped_keys, AES-256-GCM under HELIX_KEY_STORE_KEK); self-custody keys
// never reach Helix.
const keyEncryption = resolveKeyEncryptionKey(config);
const keyStore = new DbKeyStore({
  table: new WrappedKeyRepository(prisma, sqlite),
  keyEncryptionKey: keyEncryption.keyEncryptionKey,
  keyEncryptionKeyId: keyEncryption.keyEncryptionKeyId,
});
const custodyService = new CustodyService({
  records: new CustodyRepository(prisma, sqlite),
  keyStore,
  didRepository,
  credentials: credentialService,
  services: serviceRepository,
  auditTrail,
  host: config.DID_DOMAIN,
  // Named in every service's DID document (#helix): the Helix its consent requests go to, which agents check.
  helixApiUrl: config.API_BASE_URL,
  didCache,
  recheck: custodyRecheckSettings(config),
  credentialDetails: credentialCardDetails(vcService),
  // KYA-OS story C-E: rotations keep both keys for the overlap, then reissue and expire hops bound to the old kid.
  rotationOverlapSeconds: config.KEY_ROTATION_OVERLAP_SECONDS,
  hopReissuer: credentialService,
});
// Own-hosted subjects waiting for their documents are re-checked in the background.
const custodyRecheck = new CustodyRecheckScheduler(custodyService, { tickSeconds: config.CUSTODY_RECHECK_TICK_SECONDS });

// Services created through the custody routes sign consent grants through
// the KeyStore (stories rule 8).
serviceProviderService.attachCustodialKeys(custodyService);
// Delegation hops Helix adds under a stored one for a custodial agent or service
// (POST /v1/grants/:id/hops) are signed with its KeyStore key too.
credentialService.attachCustodialKeys(custodyService);
// KYA-OS story L3-C: a custodial issuer's own status list is signed through its KeyStore key too.
statusListPublisher.attachCustodialKeys(custodyService);

// KYA-OS story L3-H: the root of a consent chain is signed by the user's pairwise did:key
// (KeyStore, subjectType consent), only on the user's click on the consent page.
const consentRepository = new ConsentRepository(prisma, sqlite);
const userKeyService: UserKeyService = new UserKeyService({ repo: consentRepository, keyStore, grantsOf: userKeyGrantsFrom(credentialService), audit: auditTrail });
const consentService = new ConsentService({
  repo: consentRepository,
  userKeys: userKeyService,
  credentials: credentialService,
  revocations: revocationService,
  resolveDid: resolvePublicDid,
  apiBaseUrl: config.API_BASE_URL,
  serviceOf: consentServiceDirectory({ services: serviceRepository, custody: custodyService }),
  agentScopesOf: consentAgentScopes(serviceProviderService),
  agentNameOf: consentAgentName(custodyService),
  audit: auditTrail,
  requestTtlSeconds: config.CONSENT_REQUEST_TTL_SECONDS,
  maxWindowSeconds: config.CONSENT_MAX_WINDOW_SECONDS,
});
// The OAuth authorization server for MCP clients: a client gets a Helix-held agent per user and
// service, and its access tokens stand on a consent grant the user signs on the consent page.
// Production refuses to start without HELIX_OAUTH_SIGNING_KEY; elsewhere a per-process key is used.
const oauthService = new OAuthService({
  repo: new OAuthRepository(prisma, sqlite),
  signingKey: createOAuthSigningKey(config),
  issuer: config.API_BASE_URL,
  resolveDid: resolvePublicDid,
  agents: oauthAgentPort({ custody: custodyService, credentials: credentialService }),
  grants: oauthGrantPort({ credentials: credentialService, consent: consentService }),
  consent: oauthConsentPort(consentService),
  serviceOf: consentServiceDirectory({ services: serviceRepository, custody: custodyService }),
  audit: auditTrail,
  registrationEnabled: config.HELIX_OAUTH_DCR_ENABLED,
  accessTokenTtlSeconds: config.HELIX_OAUTH_ACCESS_TOKEN_TTL_SECONDS,
  refreshTokenTtlDays: config.HELIX_OAUTH_REFRESH_TOKEN_TTL_DAYS,
  authorizationTtlSeconds: config.HELIX_OAUTH_AUTHORIZATION_TTL_SECONDS,
  codeTtlSeconds: config.HELIX_OAUTH_CODE_TTL_SECONDS,
  clientIdleDays: config.HELIX_OAUTH_CLIENT_IDLE_DAYS,
  maxGrantWindowSeconds: config.CONSENT_MAX_WINDOW_SECONDS,
});
// An agent's card carries its active capability attestations; it has no identity credential.
const agentCardDetails = credentialCardDetails(vcService);

const app = Fastify({
  logger: {
    level: config.NODE_ENV === 'production' ? 'info' : 'debug',
    redact: ['req.headers.authorization', 'req.body.privateKey', 'req.body.privateKeyHex'],
  },
  genReqId: () => `req_${crypto.randomUUID().replace(/-/g, '').slice(0, 20)}`,
  // KYA-OS story L3-C: a per-issuer status list's id is `iss-` + base64url(issuer DID), and a hosted
  // did:web makes it longer than Fastify's default 100-character route parameter (414). 2048 holds
  // the id of any DID a URL can carry.
  routerOptions: { maxParamLength: 2048 },
});

app.addSchema({
  $id: 'Error',
  type: 'object',
  required: ['error'],
  properties: {
    error: {
      type: 'object',
      required: ['code', 'message'],
      properties: {
        code: { type: 'string' },
        message: { type: 'string' },
        requestId: { type: 'string' },
        details: { type: 'object', additionalProperties: true },
      },
    },
  },
});
app.addSchema({ $id: 'BadRequest', type: 'object', $ref: 'Error#' });
app.addSchema({ $id: 'NotFound', type: 'object', $ref: 'Error#' });
app.addSchema({ $id: 'Conflict', type: 'object', $ref: 'Error#' });

app.setErrorHandler(errorHandler);

app.get('/health', async () => ({
  status: 'ok',
  version: '0.1.0',
  environment: config.NODE_ENV,
  storageAdapter,
  database: usingPostgres ? databaseName : usingSqlite ? sqlitePath : 'disabled',
  cacheAdapter,
  // didMethod/issuerDid: exposed so test harnesses (see
  // tests/utils/liveApi.ts) can read back the actual resolved issuer DID
  // instead of duplicating loadConfig()'s did:key/did:web auto-derivation
  // logic — the issuer DID isn't always known in advance (e.g. did:web's
  // domain includes a dynamically-chosen port in tests).
  didMethod,
  issuerDid: config.HELIX_ISSUER_DID,
}));

function getDatabaseName(databaseUrl: string | undefined): string {
  if (!databaseUrl) return 'none';
  try {
    return new URL(databaseUrl).pathname.replace(/^\//, '');
  } catch {
    return 'unknown';
  }
}

async function ensureIssuerDidCached(): Promise<void> {
  const expectedPublicKey = derivePublicKey(config.HELIX_SIGNING_KEY).toLowerCase();
  const existing = await didRepository.findDidById(config.HELIX_ISSUER_DID);
  if (existing) {
    const existingPublicKey = extractEd25519PublicKeyHexFromDIDDocument(existing.didDocument);
    if (existingPublicKey !== expectedPublicKey) {
      throw new Error(
        'Configured issuer DID public key does not match HELIX_SIGNING_KEY. ' +
          'Run setup with matching issuer material or fix HELIX_ISSUER_DID before issuing VCs.',
      );
    }
    return;
  }

  const didDocument = buildDIDDocument(config.HELIX_ISSUER_DID, expectedPublicKey);
  await didRepository.createDid({
    id: config.HELIX_ISSUER_DID,
    subjectType: 'user',
    controller: config.HELIX_ISSUER_DID,
    publicKey: expectedPublicKey,
    publicKeyMultibase: didDocument.verificationMethod[0]!.publicKeyMultibase,
    hederaTransactionId: `configured-issuer:${config.HELIX_ISSUER_DID}`,
    didDocument,
  });
}

await app.register(didRoutes, { didService });
await app.register(didWebRoutes, { issuerDid: config.HELIX_ISSUER_DID, didDomain: config.DID_DOMAIN, didRepository });
await app.register(vcRoutes, {
  prefix: '/v1/vcs',
  vcService,
  statusLists: statusListService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
});
await app.register(statusListRoutes, {
  prefix: '/v1/status-list',
  statusLists: statusListService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  // An agent of this deployment claims an entry on its own list for a hand-off link it signs itself.
  signedEntryClaims: {
    resolveDid: resolvePublicDid,
    apiBaseUrl: config.API_BASE_URL,
    mayClaim: async (did) => (await consentAgentScopes(serviceProviderService)(did)) !== undefined,
    // The copy of each link an agent signs itself is kept, as for every credential Helix signs.
    storeLink: (link, signerDid, requestId) => credentialService.registerLink(link, signerDid, resolvePublicDid, requestId),
  },
});
// KYA-OS story L3-C: signed revocation requests, cascading, and the revocation signal (SSE + RFC 8935 push).
await app.register(revocationRoutes, {
  prefix: '/v1/revocations',
  revocations: revocationService,
  signerFor: (did) => credentialService.signerFor(did),
  adminApiKey: config.HELIX_ADMIN_API_KEY,
});
await app.register(eventRoutes, { prefix: '/v1/events', signals: revocationSignals, adminApiKey: config.HELIX_ADMIN_API_KEY });
// KYA-OS story F-2: the local verifier over HTTP; /v1/vp/verify is retired. It reads no database.
// No status-list binding: the list behind an agent's card is signed by the controller its DID document names.
await app.register(verifyRoutes, {
  prefix: '/v1/verify',
  allowLoopbackHttp: config.NODE_ENV !== 'production',
});
await app.register(sessionRoutes, {
  prefix: '/v1/sessions',
  publicKeyHex: jwtSessionKeyPair.publicKey,
});
await app.register(auditLogRoutes, {
  prefix: '/v1/audit-log',
  audit,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
});
await app.register(auditRoutes, {
  prefix: '/v1/audit',
  audit,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
});
await app.register(agentRoutes, {
  prefix: '/v1',
  agentService,
  credentialService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  // KYA-OS story F-3: the custody routes own POST /v1/agents.
  createAgentRoute: false,
});
await app.register(serviceProviderRoutes, {
  prefix: '/v1',
  serviceProviderService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  custody: { service: custodyService },
});
await app.register(custodyRoutes, {
  prefix: '/v1',
  custodyService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  // A POST /v1/agents body with enrollmentToken is story F-1's token onboarding, unchanged.
  enrollmentOnboarding: enrollmentOnboardingHandler(agentService),
  // KYA-OS story C-E point 5: an ancestor issuer of an agent's delegations may revoke its compromised key.
  keyRevocations: revocationService,
});
// KYA-OS story L3-H: consent requests, the consent page at authorizationUrl, renewal, withdrawal.
await app.register(consentRoutes, {
  consent: consentService,
  userKeys: userKeyService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  secureCookie: config.API_BASE_URL.startsWith('https:'),
});
// The OAuth authorization server: /.well-known/oauth-authorization-server, /oauth/*, and the
// admin-key management of resources and bindings under /v1/oauth. Introspection has no
// authorizer here, so it refuses every caller (resource servers check tokens against the JWKS).
await app.register(oauthAuthorizationServerRoutes, {
  oauth: oauthService,
  consent: consentService,
  adminApiKey: config.HELIX_ADMIN_API_KEY,
  secureCookie: config.API_BASE_URL.startsWith('https:'),
});
// KYA-OS story C-A: /{path}/did.json, /{path}/card.json and /.well-known/kya-os-card.json; after the static routes, so the wildcard never shadows them.
await app.register(entityCardRoutes, { source: createEntityCardSource({ host: config.DID_DOMAIN, didRepository, services: serviceRepository, details: (did) => custodyService.cardDetails(did), credentials: agentCardDetails }) });

const shutdown = async (): Promise<void> => {
  app.log.info('Helix ID API shutting down...');
  await custodyRecheck.stop();
  userKeyService.stopShredding();
  oauthService.stopSweeping();
  await app.close();
  statusListPublisher.stopRefresh();
  await revocationSignals.close();
  (redis as Redis | null)?.disconnect();
  await prisma?.$disconnect();
  await pool?.end();
  process.exit(0);
};

process.on('SIGTERM', () => void shutdown());
process.on('SIGINT', () => void shutdown());

const start = async (): Promise<void> => {
  try {
    await app.listen({ port: config.PORT, host: '0.0.0.0' });
    if (config.CUSTODY_RECHECK_ENABLED) custodyRecheck.start();
    if (config.USER_KEY_SHRED_INTERVAL_SECONDS > 0) userKeyService.startShredding(config.USER_KEY_SHRED_INTERVAL_SECONDS * 1000);
    if (config.HELIX_OAUTH_SWEEP_INTERVAL_SECONDS > 0) oauthService.startSweeping(config.HELIX_OAUTH_SWEEP_INTERVAL_SECONDS * 1000);
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
};

start();
