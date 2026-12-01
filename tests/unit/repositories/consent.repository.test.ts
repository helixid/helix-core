// Copyright 2026 DgVerse LLP
// User consent storage: consent_requests and user_keys on every storage backend. The Prisma
// driver runs the same contract over a small in-memory stand-in for the Prisma delegates it calls.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import { ConsentRepository, type NewConsentRequest } from '../../../src/repositories/consent.repository.js';
import { InMemoryConsentStorageDriver, PrismaConsentStorageDriver, SqliteConsentStorageDriver, createConsentStorageDriver } from '../../../src/repositories/drivers/consent.drivers.js';
import { SqliteStore } from '../../../src/storage/sqlite.js';
import { UnsupportedStorageDriverError } from '../../../src/storage/driver-registry.js';

const dir = mkdtempSync(join(tmpdir(), 'helix-consent-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

type Row = Record<string, unknown>;

/** Just enough of a Prisma model delegate: equality and null `where`, `orderBy` createdAt, unique keys. */
function delegate(key: string) {
  const rows = new Map<string, Row>();
  let tick = 0;
  const matches = (row: Row, where: Row): boolean =>
    Object.entries(where).every(([field, value]) => {
      if (value === null) return row[field] === null || row[field] === undefined;
      // `{ lte: <Date> }`: at or before.
      if (typeof value === 'object' && !(value instanceof Date)) return (row[field] as Date).getTime() <= (value as { lte: Date }).lte.getTime();
      return row[field] === value;
    });
  const ordered = (orderBy?: { createdAt: 'asc' | 'desc' }): Row[] => {
    const all = [...rows.values()].sort((a, b) => (a['createdAt'] as Date).getTime() - (b['createdAt'] as Date).getTime());
    return orderBy?.createdAt === 'desc' ? all.reverse() : all;
  };
  const defined = (data: Row): Row => Object.fromEntries(Object.entries(data).filter(([, value]) => value !== undefined));
  return {
    async create({ data }: { data: Row }) {
      if (rows.has(data[key] as string)) throw new Error('unique constraint');
      tick += 1;
      const row = { withdrawnAt: null, shreddedAt: null, decidedAt: null, consentId: null, pageTokenHash: null, display: null, caveats: null, ...defined(data), createdAt: new Date(Date.now() + tick) };
      rows.set(data[key] as string, row);
      return { ...row };
    },
    async findUnique({ where }: { where: Row }) {
      const row = rows.get(where[key] as string);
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
      const row = rows.get(where[key] as string);
      if (!row) throw new Error('record not found');
      Object.assign(row, defined(data));
      return { ...row };
    },
    async updateMany({ where, data }: { where: Row; data: Row }) {
      let count = 0;
      for (const row of rows.values()) {
        if (!matches(row, where)) continue;
        Object.assign(row, defined(data));
        count += 1;
      }
      return { count };
    },
  };
}

const fakePrisma = (): PrismaClient => ({ consentRequest: delegate('id'), userKey: delegate('did') }) as unknown as PrismaClient;

const backends: [string, () => ConsentRepository][] = [
  ['memory', () => new ConsentRepository()],
  ['sqlite', () => new ConsentRepository(undefined, new SqliteStore(join(dir, `${Math.random().toString(16).slice(2)}.sqlite`)))],
  ['postgres (Prisma driver)', () => new ConsentRepository(fakePrisma())],
];

const GRANT = { invoker: 'did:web:a:agents:1', invocationTarget: 'did:web:s:services:1', parentCapability: 'did:web:s:services:1', allowedAction: ['orders:read'], validUntil: '2027-01-01T00:00:00.000Z' };

function request(id: string, overrides: Partial<NewConsentRequest> = {}): NewConsentRequest {
  return {
    id,
    serviceDid: 'did:web:s:services:1',
    serviceUserRef: 'sha256:u1',
    agentDid: 'did:web:a:agents:1',
    grant: GRANT,
    grantDigest: 'sha256:g',
    windowUntil: new Date('2027-01-01T00:00:00Z'),
    hopLifetimeSeconds: 3600,
    display: { serviceName: 'Shop' },
    returnUrl: 'https://s.example/back',
    expiresAt: new Date('2026-12-01T00:10:00Z'),
    challengeRefHash: null,
    ...overrides,
  };
}

describe.each(backends)('consent repository (%s)', (_name, make) => {
  it('creates, finds and moves consent requests by compare-and-set', async () => {
    const repo = make();
    const created = await repo.createRequest(request('r1'));
    expect(created).toMatchObject({ id: 'r1', status: 'pending', pageTokenHash: null, decidedAt: null, consentId: null, grant: GRANT, display: { serviceName: 'Shop' }, hopLifetimeSeconds: 3600 });
    expect(created.createdAt).toBeInstanceOf(Date);
    expect(created.windowUntil.toISOString()).toBe('2027-01-01T00:00:00.000Z');
    await expect(repo.createRequest(request('r1'))).rejects.toThrow();
    await repo.createRequest(request('r2', { display: null, returnUrl: null, hopLifetimeSeconds: null, agentDid: 'did:web:a:agents:2' }));
    expect(await repo.findRequest('r2')).toMatchObject({ display: null, returnUrl: null, hopLifetimeSeconds: null });
    expect(await repo.findRequest('none')).toBeNull();
    const opened = await repo.transitionRequest('r1', 'pending', { pageTokenHash: 'h1' });
    expect(opened?.pageTokenHash).toBe('h1');
    expect(await repo.transitionRequest('r1', 'pending', {})).toMatchObject({ status: 'pending' });
    const decided = new Date('2026-12-01T00:05:00Z');
    const approved = await repo.transitionRequest('r1', 'pending', { status: 'approved', decidedAt: decided, pageTokenHash: null });
    expect(approved).toMatchObject({ status: 'approved', pageTokenHash: null });
    expect(approved?.decidedAt?.toISOString()).toBe(decided.toISOString());
    expect(await repo.transitionRequest('r1', 'pending', { status: 'denied' })).toBeNull();
    expect(await repo.transitionRequest('none', 'pending', { status: 'denied' })).toBeNull();
    expect((await repo.transitionRequest('r1', 'approved', { consentId: 'c1' }))?.consentId).toBe('c1');
    expect(await repo.hasRequestForAgent('did:web:a:agents:1')).toBe(true);
    expect(await repo.hasRequestForAgent('did:web:a:agents:9')).toBe(false);
  });

  it("finds the newest request a service made for an agent's challenge, and no other", async () => {
    const repo = make();
    await repo.createRequest(request('r-old', { challengeRefHash: 'sha-1' }));
    await repo.createRequest(request('r-new', { challengeRefHash: 'sha-1' }));
    await repo.createRequest(request('r-other-agent', { challengeRefHash: 'sha-1', agentDid: 'did:web:a:agents:2' }));
    await repo.createRequest(request('r-none'));

    expect((await repo.findRequestByChallenge('did:web:s:services:1', 'did:web:a:agents:1', 'sha-1'))?.id).toBe('r-new');
    expect((await repo.findRequestByChallenge('did:web:s:services:1', 'did:web:a:agents:2', 'sha-1'))?.id).toBe('r-other-agent');
    expect(await repo.findRequestByChallenge('did:web:s:services:2', 'did:web:a:agents:1', 'sha-1')).toBeNull();
    expect(await repo.findRequestByChallenge('did:web:s:services:1', 'did:web:a:agents:1', 'sha-2')).toBeNull();
    expect((await repo.findRequest('r-none'))?.challengeRefHash).toBeNull();
    expect((await repo.findRequest('r-new'))?.challengeRefHash).toBe('sha-1');
  });

  it("files the agent's label on a request once, and lists the approved ones filed under it, newest first", async () => {
    const repo = make();
    await repo.createRequest(request('r-a'));
    await repo.createRequest(request('r-b'));
    await repo.createRequest(request('r-pending'));
    await repo.createRequest(request('r-other', { agentDid: 'did:web:a:agents:2' }));
    for (const id of ['r-a', 'r-b', 'r-other']) await repo.transitionRequest(id, 'pending', { status: 'approved', consentId: `grant-${id}` });

    expect(await repo.fileAgentLabel('r-a', 'label-1')).toBe(true);
    expect(await repo.fileAgentLabel('r-a', 'label-2')).toBe(false);
    expect(await repo.fileAgentLabel('r-missing', 'label-1')).toBe(false);
    await repo.fileAgentLabel('r-b', 'label-1');
    await repo.fileAgentLabel('r-pending', 'label-1');
    await repo.fileAgentLabel('r-other', 'label-1');

    expect((await repo.listLabelledRequests('did:web:s:services:1', 'did:web:a:agents:1', 'label-1')).map((row) => row.id)).toEqual(['r-b', 'r-a']);
    expect((await repo.findRequest('r-a'))?.agentLabelHash).toBe('label-1');
    expect(await repo.listLabelledRequests('did:web:s:services:1', 'did:web:a:agents:1', 'label-2')).toEqual([]);
    expect(await repo.listLabelledRequests('did:web:s:services:2', 'did:web:a:agents:1', 'label-1')).toEqual([]);
  });

  it('marks expired the requests nobody answered in time, and deletes none', async () => {
    const repo = make();
    await repo.createRequest(request('old', { expiresAt: new Date('2026-12-01T00:00:00Z') }));
    await repo.createRequest(request('answered', { expiresAt: new Date('2026-11-30T00:00:00Z') }));
    await repo.createRequest(request('recent', { expiresAt: new Date('2026-12-01T00:10:00Z'), agentDid: 'did:web:a:agents:2' }));
    await repo.transitionRequest('old', 'pending', { pageTokenHash: 'h' });
    await repo.transitionRequest('answered', 'pending', { status: 'approved', consentId: 'urn:zcap:1' });
    expect(await repo.expireRequests(new Date('2026-11-29T00:00:00Z'))).toBe(0);
    // At that very moment a request has expired; one already answered keeps its answer.
    expect(await repo.expireRequests(new Date('2026-12-01T00:00:00Z'))).toBe(1);
    expect(await repo.findRequest('old')).toMatchObject({ status: 'expired', pageTokenHash: null });
    expect(await repo.findRequest('answered')).toMatchObject({ status: 'approved', consentId: 'urn:zcap:1' });
    expect(await repo.findRequest('recent')).toMatchObject({ status: 'pending' });
    expect(await repo.expireRequests(new Date('2026-12-01T00:00:00Z'))).toBe(0);
    expect(await repo.hasRequestForAgent('did:web:a:agents:1')).toBe(true);
  });

  it('keeps user keys per (service, user), newest live one first, and marks them shredded once', async () => {
    const repo = make();
    const first = await repo.createUserKey({ did: 'did:key:z1', kid: 'did:key:z1#z1', serviceDid: 'did:web:s', serviceUserRef: 'u' });
    expect(first).toMatchObject({ did: 'did:key:z1', shreddedAt: null });
    await expect(repo.createUserKey({ did: 'did:key:z1', kid: 'x', serviceDid: 'did:web:s', serviceUserRef: 'u' })).rejects.toThrow();
    await repo.createUserKey({ did: 'did:key:z2', kid: 'did:key:z2#z2', serviceDid: 'did:web:s', serviceUserRef: 'u' });
    await repo.createUserKey({ did: 'did:key:z3', kid: 'did:key:z3#z3', serviceDid: 'did:web:other', serviceUserRef: 'u' });
    expect((await repo.findLiveUserKey('did:web:s', 'u'))?.did).toBe('did:key:z2');
    expect(await repo.findLiveUserKey('did:web:s', 'nobody')).toBeNull();
    expect((await repo.listLiveUserKeys()).map((key) => key.did)).toEqual(['did:key:z1', 'did:key:z2', 'did:key:z3']);
    const at = new Date('2026-12-02T00:00:00Z');
    expect(await repo.markUserKeyShredded('did:key:z2', at)).toBe(true);
    expect(await repo.markUserKeyShredded('did:key:z2', at)).toBe(false);
    expect(await repo.markUserKeyShredded('did:key:none', at)).toBe(false);
    expect((await repo.findUserKey('did:key:z2'))?.shreddedAt?.toISOString()).toBe(at.toISOString());
    expect(await repo.findUserKey('did:key:none')).toBeNull();
    expect((await repo.findLiveUserKey('did:web:s', 'u'))?.did).toBe('did:key:z1');
    expect((await repo.listLiveUserKeys()).map((key) => key.did)).toEqual(['did:key:z1', 'did:key:z3']);
  });

});

describe('consent storage drivers', () => {
  it('picks the driver by kind and refuses a missing dependency or an unknown kind', () => {
    expect(createConsentStorageDriver('memory', {})).toBeInstanceOf(InMemoryConsentStorageDriver);
    expect(createConsentStorageDriver('postgres', { prisma: fakePrisma() })).toBeInstanceOf(PrismaConsentStorageDriver);
    expect(createConsentStorageDriver('sqlite', { sqlite: new SqliteStore(join(dir, 'kind.sqlite')) })).toBeInstanceOf(SqliteConsentStorageDriver);
    expect(() => createConsentStorageDriver('postgres', {})).toThrow(/deps.prisma/);
    expect(() => createConsentStorageDriver('sqlite', {})).toThrow(/deps.sqlite/);
    expect(() => createConsentStorageDriver('mongo' as never, {})).toThrow(UnsupportedStorageDriverError);
  });

  it('reads Prisma rows whose JSON members are missing as empty', async () => {
    const prisma = fakePrisma() as unknown as { consentRequest: { create(args: unknown): Promise<unknown> } };
    await prisma.consentRequest.create({ data: { ...request('r9'), display: undefined } });
    const driver = new PrismaConsentStorageDriver(prisma as unknown as PrismaClient);
    expect((await driver.findRequest('r9'))?.display).toBeNull();
    // A row from before requests carried a challenge reference reads as none.
    await prisma.consentRequest.create({ data: { ...request('r10'), challengeRefHash: undefined } });
    expect((await driver.findRequest('r10'))?.challengeRefHash).toBeNull();
    expect((await driver.findRequest('r10'))?.agentLabelHash).toBeNull();
  });

  it('gives a SQLite database made before challenge references the column, and keeps its rows', async () => {
    const path = join(dir, 'old.sqlite');
    const old = new SqliteStore(path);
    old.execute(`CREATE TABLE consent_requests (
      id TEXT PRIMARY KEY, service_did TEXT NOT NULL, service_user_ref TEXT NOT NULL, agent_did TEXT NOT NULL, grant_json TEXT NOT NULL,
      grant_digest TEXT NOT NULL, window_until TEXT NOT NULL, hop_lifetime_seconds INTEGER, display TEXT, return_url TEXT, status TEXT NOT NULL,
      page_token_hash TEXT, expires_at TEXT NOT NULL, created_at TEXT NOT NULL, decided_at TEXT, consent_id TEXT)`);
    old.execute(`INSERT INTO consent_requests VALUES ('r-before', 'did:web:s:services:1', 'sha256:u1', 'did:web:a:agents:1', '${JSON.stringify(GRANT)}',
      'sha256:g', '2027-01-01T00:00:00.000Z', NULL, NULL, NULL, 'pending', NULL, '2026-12-01T00:10:00.000Z', '2026-12-01T00:00:00.000Z', NULL, NULL)`);

    const repo = new ConsentRepository(undefined, new SqliteStore(path));
    expect((await repo.findRequest('r-before'))?.challengeRefHash).toBeNull();
    expect((await repo.findRequest('r-before'))?.agentLabelHash).toBeNull();
    await repo.createRequest(request('r-after', { challengeRefHash: 'sha-x' }));
    expect((await repo.findRequestByChallenge('did:web:s:services:1', 'did:web:a:agents:1', 'sha-x'))?.id).toBe('r-after');
    // Opening it again finds the column already there.
    expect(await new ConsentRepository(undefined, new SqliteStore(path)).findRequest('r-after')).not.toBeNull();
  });
});
