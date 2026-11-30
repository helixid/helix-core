// Copyright 2026 DgVerse LLP
// KYA-OS story F-3 against PostgreSQL: the migration's tables, the Prisma drivers, and a self-custody agent leaving no private key in the database.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import { createTestPrisma } from '../utils/prisma.js';
import { CustodyRepository, WrappedKeyRepository } from '../../src/repositories/custody.repository.js';
import { DidRepository } from '../../src/repositories/did.repository.js';
import { ServiceRepository } from '../../src/repositories/service.repository.js';
import { DbKeyStore } from '../../src/services/custody/db-key-store.js';
import { CustodyService } from '../../src/services/custody/custody.service.js';
import { TestAuditTrail } from '../utils/TestAuditTrail.js';
import { clientKey, enrollmentSignature, rotationProof } from '../unit/services/custody/harness.js';

let prisma: PrismaClient;
const suffix = Math.random().toString(16).slice(2, 10);

beforeAll(() => {
  prisma = createTestPrisma();
});

afterAll(async () => {
  await prisma.$executeRawUnsafe(`DELETE FROM custody_keys WHERE did LIKE '%${suffix}%'`);
  await prisma.$executeRawUnsafe(`DELETE FROM custody_records WHERE did LIKE '%${suffix}%'`);
  await prisma.$executeRawUnsafe(`DELETE FROM wrapped_keys WHERE did LIKE '%${suffix}%'`);
  await prisma.$executeRawUnsafe(`DELETE FROM did_updates WHERE "didId" LIKE '%${suffix}%'`);
  await prisma.$executeRawUnsafe(`DELETE FROM services WHERE did LIKE '%${suffix}%'`);
  await prisma.$executeRawUnsafe(`DELETE FROM dids WHERE id LIKE '%${suffix}%'`);
  await prisma.$disconnect();
});

function service(): { custody: CustodyService; wrapped: WrappedKeyRepository; records: CustodyRepository } {
  const records = new CustodyRepository(prisma);
  const wrapped = new WrappedKeyRepository(prisma);
  const custody = new CustodyService({
    records,
    keyStore: new DbKeyStore({ table: wrapped, keyEncryptionKey: '7c'.repeat(32) }),
    didRepository: new DidRepository(prisma),
    credentials: {
      issuerDid: 'did:web:helix.example',
      issueAttestations: async (input) => input.capabilities.map((capability, index) => ({ id: index === 0 ? `vc:${suffix}` : `vc:${suffix}:${capability}` })),
      revokeAgent: async () => ({ attestations: [`vc:${suffix}`], links: [] }),
    },
    services: new ServiceRepository(prisma),
    auditTrail: new TestAuditTrail(),
    host: `helix-${suffix}.example`,
  });
  return { custody, wrapped, records };
}

const context = { requestId: 'req_pg', actor: 'admin' };

describe('custody on PostgreSQL', () => {
  it('a self-custody agent: no wrapped key and no private material in any custody table', async () => {
    const { custody } = service();
    const key = clientKey();
    const created = await custody.createAgent({ name: `Self ${suffix}`, scopes: ['read:orders'], keyCustody: 'self' }, context);
    const challenge = await custody.enrollmentChallenge(created.enrollmentToken);
    const enrolled = await custody.enroll(
      { enrollmentToken: created.enrollmentToken, publicKeyJwk: key.publicKeyJwk, signature: enrollmentSignature(key, challenge.did, challenge.kid, challenge.nonce) },
      context,
    );
    expect(enrolled).toMatchObject({ status: 'active', keyCustody: 'self', credentialVcId: `vc:${suffix}` });
    expect(await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM wrapped_keys WHERE did = $1`, enrolled.did)).toEqual([{ n: 0 }]);
    expect(await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM did_keys WHERE did = $1`, enrolled.did)).toEqual([{ n: 0 }]);
    const rows = JSON.stringify([
      await prisma.$queryRawUnsafe(`SELECT * FROM custody_records WHERE did = $1`, enrolled.did),
      await prisma.$queryRawUnsafe(`SELECT * FROM custody_keys WHERE did = $1`, enrolled.did),
      await prisma.$queryRawUnsafe(`SELECT * FROM dids WHERE id = $1`, enrolled.did),
    ]);
    for (const form of key.forms) expect(rows).not.toContain(form);
  });

  it('a custodial agent: one wrapped row, signing, rotation to self shreds it', async () => {
    const { custody, wrapped } = service();
    const agent = await custody.createAgent({ name: `Custodial ${suffix}`, keyCustody: 'helix' }, context);
    const [row] = await wrapped.list(agent.did);
    expect(row).toMatchObject({ algorithm: 'A256GCM', subjectType: 'agent', shreddedAt: null });
    expect(row!.ciphertext.length).toBeGreaterThan(0);
    expect((await custody.sign(agent.did, { payload: 'AQID' }, context, 'agent')).signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    const key = clientKey();
    const changed = await custody.changeCustody(agent.did, { keyCustody: 'self', publicKeyJwk: key.publicKeyJwk, proof: rotationProof(key, agent.did, `${agent.did}#key-2`) }, context);
    expect(changed.previousKeyShredded).toBe(true);
    const [after] = await wrapped.list(agent.did);
    expect(after).toMatchObject({ ciphertext: '', nonce: '' });
    expect(after!.shreddedAt).toBeInstanceOf(Date);
    const report = await custody.conformanceSubjects();
    expect(report.find((subject) => subject.did === agent.did)).toMatchObject({ keyCustody: 'self' });
  });

  it('schedules, claims and activates the background re-check on PostgreSQL, once across two instances', async () => {
    const first = service();
    const second = service();
    const did = `did:web:owner-${suffix}.example:agents:recheck`;
    const created = await first.custody.createAgent({ name: `Recheck ${suffix}`, keyCustody: 'helix', didHosting: 'own', did }, context);
    const row = (await first.records.findRecord(did))!;
    expect(row).toMatchObject({ status: 'pending_resolution', recheckAttempts: 0 });
    expect(row.nextRecheckAt!.getTime() - row.pendingResolutionSince!.getTime()).toBe(120_000);
    expect((await first.records.listDueRechecks(row.nextRecheckAt!, 500)).map((due) => due.did)).toContain(did);
    const claims = await Promise.all([
      first.records.claimRecheck(did, row.nextRecheckAt!, { nextRecheckAt: new Date(row.nextRecheckAt!.getTime() + 240_000), recheckAttempts: 1 }),
      second.records.claimRecheck(did, row.nextRecheckAt!, { nextRecheckAt: new Date(row.nextRecheckAt!.getTime() + 240_000), recheckAttempts: 1 }),
    ]);
    expect(claims.filter(Boolean)).toHaveLength(1);
    const activations = await Promise.all([
      first.records.transitionStatus(did, 'pending_resolution', { status: 'active', nextRecheckAt: null }),
      second.records.transitionStatus(did, 'pending_resolution', { status: 'active', nextRecheckAt: null }),
    ]);
    expect(activations.filter(Boolean)).toHaveLength(1);
    expect(await first.records.findRecord(did)).toMatchObject({ status: 'active', recheckAttempts: 1, nextRecheckAt: null });
    expect(created.status).toBe('pending_resolution');
  });

  it('revoking an agent deactivates its DID on PostgreSQL, and Helix signs nothing more for it', async () => {
    const { custody } = service();
    const agent = await custody.createAgent({ name: `Revoked ${suffix}`, scopes: ['read:orders'], keyCustody: 'helix' }, context);
    const revoked = await custody.revokeAgent(agent.did, context);
    expect(revoked).toMatchObject({ did: agent.did, revokedAttestations: [`vc:${suffix}`], revokedLinks: [], didDeactivated: true });
    expect((await new DidRepository(prisma).findDidById(agent.did))?.deactivatedAt).toBeInstanceOf(Date);
    await expect(custody.sign(agent.did, { payload: 'AQID' }, context, 'agent')).rejects.toMatchObject({ code: 'AGENT_REVOKED' });
    expect((await custody.revokeAgent(agent.did, context)).didDeactivated).toBe(true);
  });

  it('stores requestedDomains and maxDelegationDepth on PostgreSQL', async () => {
    const { custody, records } = service();
    const agent = await custody.createAgent({ name: `Router ${suffix}`, keyCustody: 'helix', requestedDomains: ['orders.example'], maxDelegationDepth: 4 }, context);
    expect(await records.findRecord(agent.did)).toMatchObject({ requestedDomains: ['https://orders.example'], maxDelegationDepth: 4 });
    const [row] = await prisma.$queryRawUnsafe<{ requestedDomains: unknown; maxDelegationDepth: number }[]>(
      'SELECT "requestedDomains", "maxDelegationDepth" FROM custody_records WHERE did = $1',
      agent.did,
    );
    expect(row).toEqual({ requestedDomains: ['https://orders.example'], maxDelegationDepth: 4 });
  });

  it('a self-custody service and the record listing', async () => {
    const { custody, records } = service();
    const created = await custody.createService({ name: `svc-${suffix}`, domain: 'svc.example', requiredScopes: ['a'], keyCustody: 'self', publicKeyJwk: clientKey().publicKeyJwk }, context);
    expect(created.service?.did).toBe(created.did);
    expect((await records.listRecords({ subjectType: 'service', dids: [created.did] })).map((row) => row.did)).toEqual([created.did]);
  });
});
