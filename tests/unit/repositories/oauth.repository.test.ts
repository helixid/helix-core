// Copyright 2026 DgVerse LLP
// The OAuth authorization server's storage on every backend. The Prisma driver runs the same contract over a small
// in-memory stand-in for the Prisma delegates it calls, with unique columns that fail like Prisma (P2002).
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import {
  OAuthRepository,
  bindingLiveKey,
  type NewOAuthAuthorizationRequest,
  type NewOAuthRefreshToken,
  type NewOAuthResource,
} from '../../../src/repositories/oauth.repository.js';
import { createOAuthStorageDriver, InMemoryOAuthStorageDriver, PrismaOAuthStorageDriver, SqliteOAuthStorageDriver } from '../../../src/repositories/drivers/oauth.drivers.js';
import { SqliteStore } from '../../../src/storage/sqlite.js';
import { UnsupportedStorageDriverError } from '../../../src/storage/driver-registry.js';

const dir = mkdtempSync(join(tmpdir(), 'helix-oauth-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

type Row = Record<string, unknown>;

/** A where clause as the OAuth driver writes them: equality, null, lte/lt, in, not null, and OR. */
function matches(row: Row, where: Row): boolean {
  return Object.entries(where).every(([field, value]) => {
    if (field === 'OR') return (value as Row[]).some((branch) => matches(row, branch));
    const actual = row[field];
    if (value === null) return actual === null || actual === undefined;
    if (value instanceof Date) return actual instanceof Date && actual.getTime() === value.getTime();
    if (typeof value === 'object') {
      const op = value as { lte?: Date; lt?: Date; in?: unknown[]; not?: unknown };
      if ('lte' in op) return actual instanceof Date && actual.getTime() <= op.lte!.getTime();
      if ('lt' in op) return actual instanceof Date && actual.getTime() < op.lt!.getTime();
      if ('in' in op) return op.in!.includes(actual);
      if ('not' in op && op.not === null) return actual !== null && actual !== undefined;
      throw new Error(`stand-in: unsupported filter ${JSON.stringify(value)}`);
    }
    return actual === value;
  });
}

/** Prisma's unique violation, as the driver tells it apart. */
const p2002 = (): Error => Object.assign(new Error('Unique constraint failed'), { code: 'P2002' });

/** `nullable`: columns Prisma returns as null when never set, as a real client does. */
function delegate(key: string, uniques: string[] = [], nullable: string[] = []) {
  const rows = new Map<string, Row>();
  let tick = 0;
  const ordered = (orderBy?: { createdAt: 'asc' | 'desc' }): Row[] => {
    const all = [...rows.values()].sort((a, b) => (a['createdAt'] as Date).getTime() - (b['createdAt'] as Date).getTime());
    return orderBy?.createdAt === 'desc' ? all.reverse() : all;
  };
  const defined = (data: Row): Row => Object.fromEntries(Object.entries(data).filter(([, value]) => value !== undefined));
  const clash = (candidate: Row, self?: Row): boolean =>
    uniques.some((column) => candidate[column] !== null && candidate[column] !== undefined && [...rows.values()].some((row) => row !== self && row[column] === candidate[column]));
  const findOne = (where: Row): Row | undefined => (key in where ? rows.get(where[key] as string) : [...rows.values()].find((row) => matches(row, where)));
  return {
    async create({ data }: { data: Row }) {
      const row: Row = { ...Object.fromEntries(nullable.map((column) => [column, null])), ...defined(data) };
      if (rows.has(row[key] as string) || clash(row)) throw p2002();
      tick += 1;
      const created = new Date(Date.now() + tick);
      Object.assign(row, { createdAt: created, ...('updatedAt' in row ? {} : { updatedAt: created }) });
      rows.set(row[key] as string, row);
      return { ...row };
    },
    async findUnique({ where }: { where: Row }) {
      const row = findOne(where);
      return row ? { ...row } : null;
    },
    async findFirst({ where, orderBy }: { where: Row; orderBy?: { createdAt: 'asc' | 'desc' } }) {
      const row = ordered(orderBy).find((candidate) => matches(candidate, where));
      return row ? { ...row } : null;
    },
    async findMany({ where, orderBy }: { where: Row; orderBy?: { createdAt: 'asc' | 'desc' } }) {
      return ordered(orderBy).filter((row) => matches(row, where)).map((row) => ({ ...row }));
    },
    async update({ where, data }: { where: Row; data: Row }) {
      const row = findOne(where);
      if (!row) throw new Error('record not found');
      Object.assign(row, defined(data));
      return { ...row };
    },
    async updateMany({ where, data }: { where: Row; data: Row }) {
      let count = 0;
      for (const row of rows.values()) {
        if (!matches(row, where)) continue;
        const next = { ...row, ...defined(data) };
        // Prisma's DbNull clears a nullable Json column.
        for (const [field, value] of Object.entries(next)) if (typeof value === 'object' && value !== null && value.constructor?.name === 'DbNull') next[field] = null;
        if (clash(next, row)) throw p2002();
        Object.assign(row, next, 'updatedAt' in row ? { updatedAt: new Date() } : {});
        count += 1;
      }
      return { count };
    },
  };
}

const fakePrisma = (): PrismaClient =>
  ({
    oAuthResource: delegate('id', ['liveResource'], ['liveResource', 'logoUrl', 'defaultScopes', 'allowedClientIds', 'revokedAt']),
    oAuthClient: delegate('clientId', [], ['secretHash', 'lastUsedAt', 'disabledAt']),
    oAuthAuthorizationRequest: delegate('id', [], ['state', 'serviceUserRef', 'agentDid', 'consentRequestId']),
    oAuthAgentBinding: delegate('id', ['liveKey'], ['liveKey', 'retiredAt']),
    oAuthAuthorizationCode: delegate('codeHash', [], ['usedAt']),
    oAuthRefreshToken: delegate('tokenHash', [], ['rotatedAt', 'revokedAt', 'revokedReason']),
  }) as unknown as PrismaClient;

const backends: [string, () => OAuthRepository][] = [
  ['memory', () => new OAuthRepository()],
  ['sqlite', () => new OAuthRepository(undefined, new SqliteStore(join(dir, `${Math.random().toString(16).slice(2)}.sqlite`)))],
  ['postgres (Prisma driver)', () => new OAuthRepository(fakePrisma())],
];

const SERVICE = 'did:web:s.example:services:1';
const MCP = 'https://mcp.s.example/mcp';

function resource(id: string, overrides: Partial<NewOAuthResource> = {}): NewOAuthResource {
  return {
    id,
    resource: MCP,
    serviceDid: SERVICE,
    loginUrl: 'https://s.example/login',
    displayName: 'Orders',
    logoUrl: 'https://s.example/logo.png',
    scopes: ['orders:read', 'orders:admin'],
    defaultScopes: ['orders:read'],
    registrationPolicy: 'open',
    allowedClientIds: null,
    grantWindowSeconds: 30 * 86400,
    ...overrides,
  };
}

function authorization(id: string, overrides: Partial<NewOAuthAuthorizationRequest> = {}): NewOAuthAuthorizationRequest {
  return {
    id,
    clientId: 'c1',
    resourceId: 'res1',
    redirectUri: 'http://127.0.0.1:7777/cb',
    state: 'st',
    codeChallenge: 'challenge',
    scopes: ['orders:read'],
    browserTokenHash: 'bh',
    expiresAt: new Date('2026-12-16T10:10:00Z'),
    ...overrides,
  };
}

function refresh(tokenHash: string, overrides: Partial<NewOAuthRefreshToken> = {}): NewOAuthRefreshToken {
  return {
    tokenHash,
    familyId: 'fam1',
    clientId: 'c1',
    resource: MCP,
    agentDid: 'did:web:h.example:agents:a1',
    grantId: 'urn:uuid:grant-1',
    scopes: ['orders:read'],
    expiresAt: new Date('2027-01-15T00:00:00Z'),
    ...overrides,
  };
}

describe.each(backends)('oauth repository (%s)', (_name, make) => {
  it('registers one live resource per URL, updates it, and frees the URL on revocation', async () => {
    const repo = make();
    const created = await repo.createResource(resource('res1'));
    expect(created).toMatchObject({ id: 'res1', resource: MCP, scopes: ['orders:read', 'orders:admin'], defaultScopes: ['orders:read'], allowedClientIds: null, revokedAt: null });
    expect(created?.createdAt).toBeInstanceOf(Date);
    expect(created).not.toHaveProperty('liveResource');
    expect(await repo.createResource(resource('res2'))).toBeNull();
    expect((await repo.findLiveResource(MCP))?.id).toBe('res1');
    expect(await repo.findLiveResource('https://other.example/mcp')).toBeNull();

    const updated = await repo.updateResource('res1', { displayName: 'Orders API', allowedClientIds: ['c1'], registrationPolicy: 'allowlist', defaultScopes: null });
    expect(updated).toMatchObject({ displayName: 'Orders API', allowedClientIds: ['c1'], registrationPolicy: 'allowlist', defaultScopes: null, loginUrl: 'https://s.example/login' });
    expect(await repo.updateResource('none', { displayName: 'x' })).toBeNull();

    await repo.createResource(resource('res3', { resource: 'https://mcp.s.example/other' }));
    expect((await repo.listLiveResources(SERVICE)).map((row) => row.id)).toEqual(['res1', 'res3']);

    const at = new Date('2026-12-16T12:00:00Z');
    expect(await repo.revokeResource('res1', at)).toBe(true);
    expect(await repo.revokeResource('res1', at)).toBe(false);
    expect((await repo.findResource('res1'))?.revokedAt?.toISOString()).toBe(at.toISOString());
    expect(await repo.findLiveResource(MCP)).toBeNull();
    expect(await repo.updateResource('res1', { displayName: 'late' })).toBeNull();
    expect((await repo.listLiveResources(SERVICE)).map((row) => row.id)).toEqual(['res3']);
    // The URL is free again: a new live registration.
    expect((await repo.createResource(resource('res4')))?.id).toBe('res4');
    expect((await repo.findLiveResource(MCP))?.id).toBe('res4');
  });

  it('registers clients, records use, and disables idle ones', async () => {
    const repo = make();
    const client = await repo.createClient({
      clientId: 'c1',
      secretHash: null,
      clientName: 'Inspector',
      redirectUris: ['http://127.0.0.1:6274/cb'],
      tokenEndpointAuthMethod: 'none',
      grantTypes: ['authorization_code', 'refresh_token'],
    });
    expect(client).toMatchObject({ clientId: 'c1', secretHash: null, redirectUris: ['http://127.0.0.1:6274/cb'], lastUsedAt: null, disabledAt: null });
    await repo.createClient({ clientId: 'c2', secretHash: 'ab'.repeat(32), clientName: 'Server app', redirectUris: ['https://app.example/cb'], tokenEndpointAuthMethod: 'client_secret_basic', grantTypes: ['authorization_code'] });
    expect(await repo.findClient('none')).toBeNull();

    const used = new Date(Date.now() + 60_000);
    await repo.touchClient('c1', used);
    expect((await repo.findClient('c1'))?.lastUsedAt?.toISOString()).toBe(used.toISOString());

    // c2 never used: created before the cut-off, so it is idle; c1 was used after it.
    const disabledAt = new Date(Date.now() + 120_000);
    expect(await repo.disableIdleClients(new Date(Date.now() + 30_000), disabledAt)).toBe(1);
    expect((await repo.findClient('c2'))?.disabledAt?.toISOString()).toBe(disabledAt.toISOString());
    expect((await repo.findClient('c1'))?.disabledAt).toBeNull();
    expect(await repo.disableIdleClients(new Date(Date.now() + 30_000), disabledAt)).toBe(0);
  });

  it('moves authorization requests by compare-and-set and expires only open ones', async () => {
    const repo = make();
    const created = await repo.createAuthorizationRequest(authorization('a1'));
    expect(created).toMatchObject({ id: 'a1', status: 'pending', serviceUserRef: null, agentDid: null, consentRequestId: null, scopes: ['orders:read'], state: 'st' });
    await repo.createAuthorizationRequest(authorization('a2', { state: null }));
    expect((await repo.findAuthorizationRequest('a2'))?.state).toBeNull();

    const loggedIn = await repo.transitionAuthorizationRequest('a1', 'pending', { status: 'logged_in', serviceUserRef: 'sha256:u1', agentDid: 'did:web:h.example:agents:a1', consentRequestId: 'cr1' });
    expect(loggedIn).toMatchObject({ status: 'logged_in', serviceUserRef: 'sha256:u1', agentDid: 'did:web:h.example:agents:a1', consentRequestId: 'cr1' });
    expect(await repo.transitionAuthorizationRequest('a1', 'pending', { status: 'denied' })).toBeNull();
    expect(await repo.transitionAuthorizationRequest('none', 'pending', { status: 'denied' })).toBeNull();
    expect((await repo.transitionAuthorizationRequest('a1', 'logged_in', { status: 'code_issued' }))?.status).toBe('code_issued');

    await repo.createAuthorizationRequest(authorization('a3'));
    await repo.transitionAuthorizationRequest('a3', 'pending', { status: 'logged_in' });
    await repo.createAuthorizationRequest(authorization('a4', { expiresAt: new Date('2026-12-16T11:00:00Z') }));
    // a2 (pending) and a3 (logged in) are past due; a1 is done, a4 not yet due.
    expect(await repo.expireAuthorizationRequests(new Date('2026-12-16T10:30:00Z'))).toBe(2);
    expect((await repo.findAuthorizationRequest('a2'))?.status).toBe('expired');
    expect((await repo.findAuthorizationRequest('a3'))?.status).toBe('expired');
    expect((await repo.findAuthorizationRequest('a1'))?.status).toBe('code_issued');
    expect((await repo.findAuthorizationRequest('a4'))?.status).toBe('pending');
  });

  it('keeps one live agent binding per (client, service, user) and makes room after retirement', async () => {
    const repo = make();
    const triple = { clientId: 'c1', serviceDid: SERVICE, serviceUserRef: 'sha256:u1' };
    const first = await repo.createBinding({ id: 'b1', ...triple, agentDid: 'did:web:h.example:agents:a1' });
    expect(first).toMatchObject({ id: 'b1', agentDid: 'did:web:h.example:agents:a1', retiredAt: null });
    expect(first).not.toHaveProperty('liveKey');
    // A concurrent first consent loses: no second live agent for the same triple.
    expect(await repo.createBinding({ id: 'b2', ...triple, agentDid: 'did:web:h.example:agents:a2' })).toBeNull();
    await repo.createBinding({ id: 'b3', ...triple, clientId: 'c2', agentDid: 'did:web:h.example:agents:a3' });
    expect((await repo.findLiveBinding('c1', SERVICE, 'sha256:u1'))?.id).toBe('b1');
    expect(await repo.findLiveBinding('c1', SERVICE, 'sha256:u9')).toBeNull();
    expect((await repo.listLiveBindings(SERVICE)).map((row) => row.id)).toEqual(['b1', 'b3']);
    expect((await repo.listLiveBindingsOfAgent('did:web:h.example:agents:a1')).map((row) => row.id)).toEqual(['b1']);

    const at = new Date('2026-12-16T12:00:00Z');
    expect(await repo.retireBinding('b1', at)).toBe(true);
    expect(await repo.retireBinding('b1', at)).toBe(false);
    expect((await repo.findBinding('b1'))?.retiredAt?.toISOString()).toBe(at.toISOString());
    expect(await repo.findLiveBinding('c1', SERVICE, 'sha256:u1')).toBeNull();
    expect(await repo.listLiveBindingsOfAgent('did:web:h.example:agents:a1')).toEqual([]);
    // The revoked agent's next authorization gets a new DID.
    expect((await repo.createBinding({ id: 'b4', ...triple, agentDid: 'did:web:h.example:agents:a4' }))?.agentDid).toBe('did:web:h.example:agents:a4');
    expect(bindingLiveKey(triple)).toBe(`c1 ${SERVICE} sha256:u1`);
  });

  it('consumes an authorization code exactly once', async () => {
    const repo = make();
    const code = await repo.createCode({
      codeHash: 'h1',
      authorizationRequestId: 'a1',
      clientId: 'c1',
      resource: MCP,
      redirectUri: 'http://127.0.0.1:7777/cb',
      codeChallenge: 'challenge',
      scopes: ['orders:read'],
      agentDid: 'did:web:h.example:agents:a1',
      grantId: 'urn:uuid:grant-1',
      expiresAt: new Date('2026-12-16T10:01:00Z'),
    });
    expect(code).toMatchObject({ codeHash: 'h1', usedAt: null, scopes: ['orders:read'] });
    const at = new Date('2026-12-16T10:00:30Z');
    expect((await repo.consumeCode('h1', at))?.usedAt?.toISOString()).toBe(at.toISOString());
    expect(await repo.consumeCode('h1', at)).toBeNull();
    expect(await repo.consumeCode('none', at)).toBeNull();
    expect((await repo.findCode('h1'))?.usedAt?.toISOString()).toBe(at.toISOString());
  });

  it('rotates refresh tokens once and revokes whole families', async () => {
    const repo = make();
    expect(await repo.createRefreshToken(refresh('t1'))).toMatchObject({ tokenHash: 't1', rotatedAt: null, revokedAt: null, revokedReason: null });
    const at = new Date('2026-12-16T10:00:00Z');
    expect((await repo.rotateRefreshToken('t1', at))?.rotatedAt?.toISOString()).toBe(at.toISOString());
    // Already rotated: a second use is reuse, and the caller revokes the family.
    expect(await repo.rotateRefreshToken('t1', at)).toBeNull();
    await repo.createRefreshToken(refresh('t2'));
    await repo.createRefreshToken(refresh('t3', { familyId: 'fam2' }));
    await repo.createRefreshToken(refresh('t4', { familyId: 'fam3', grantId: 'urn:uuid:grant-2' }));
    expect(await repo.isFamilyRevoked('fam1')).toBe(false);

    expect(await repo.revokeFamily('fam1', at, 'refresh_reuse')).toBe(2);
    expect(await repo.revokeFamily('fam1', at, 'refresh_reuse')).toBe(0);
    expect(await repo.isFamilyRevoked('fam1')).toBe(true);
    expect(await repo.findRefreshToken('t2')).toMatchObject({ revokedReason: 'refresh_reuse' });
    // A revoked token never rotates.
    expect(await repo.rotateRefreshToken('t2', at)).toBeNull();

    // A withdrawn grant ends every family issued under it, and no other.
    expect(await repo.revokeFamiliesOfGrant('urn:uuid:grant-1', at, 'grant_revoked')).toBe(1);
    expect(await repo.isFamilyRevoked('fam2')).toBe(true);
    expect(await repo.isFamilyRevoked('fam3')).toBe(false);
    expect(await repo.findRefreshToken('none')).toBeNull();
  });
});

describe('oauth storage driver factory', () => {
  it('builds each driver and refuses a missing dependency or an unknown kind', () => {
    expect(createOAuthStorageDriver('memory', {})).toBeInstanceOf(InMemoryOAuthStorageDriver);
    expect(createOAuthStorageDriver('postgres', { prisma: fakePrisma() })).toBeInstanceOf(PrismaOAuthStorageDriver);
    expect(createOAuthStorageDriver('sqlite', { sqlite: new SqliteStore(join(dir, 'factory.sqlite')) })).toBeInstanceOf(SqliteOAuthStorageDriver);
    expect(() => createOAuthStorageDriver('postgres', {})).toThrow(/requires deps.prisma/);
    expect(() => createOAuthStorageDriver('sqlite', {})).toThrow(/requires deps.sqlite/);
    expect(() => createOAuthStorageDriver('mongo' as never, {})).toThrow(UnsupportedStorageDriverError);
  });

  it('refuses a duplicate id outright (a caller bug), unlike a duplicate live URL', async () => {
    const repo = new OAuthRepository(undefined, new SqliteStore(join(dir, 'dup.sqlite')));
    await repo.createResource(resource('res1'));
    await expect(repo.createResource(resource('res1', { resource: 'https://elsewhere.example/mcp' }))).rejects.toThrow(/already exists/);
  });
});
