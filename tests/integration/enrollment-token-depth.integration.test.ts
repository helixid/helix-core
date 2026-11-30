// Copyright 2026 DgVerse LLP
// An enrollment token keeps its maxDelegationDepth on every storage backend,
// so redeeming it can write that depth into the agent's base visas.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import { createTestPrisma } from '../utils/prisma.js';
import { AgentRepository } from '../../src/repositories/agent.repository.js';
import { SqliteStore } from '../../src/storage/sqlite.js';

const suffix = Math.random().toString(16).slice(2, 10);
const dir = mkdtempSync(join(tmpdir(), 'helix-enrollment-depth-'));
let prisma: PrismaClient;

beforeAll(() => {
  prisma = createTestPrisma();
});

afterAll(async () => {
  await prisma.$executeRawUnsafe(`DELETE FROM enrollment_tokens WHERE "tokenHash" LIKE '%${suffix}%'`);
  await prisma.$disconnect();
  rmSync(dir, { recursive: true, force: true });
});

const backends: [string, () => AgentRepository][] = [
  ['PostgreSQL', () => new AgentRepository(prisma)],
  ['SQLite', () => new AgentRepository(undefined, new SqliteStore(join(dir, `${Math.random().toString(16).slice(2)}.sqlite`)))],
];

describe.each(backends)('enrollment token delegation depth on %s', (_name, make) => {
  it.each([0, 3])('stores maxDelegationDepth=%s and reads it back by hash and by id', async (maxDelegationDepth) => {
    const repository = make();
    const tokenHash = `depth-${maxDelegationDepth}-${suffix}-${Math.random().toString(16).slice(2, 8)}`;
    const created = await repository.createEnrollmentToken({
      tokenHash,
      agentName: 'Depth Agent',
      requestedScopes: '["read:orders"]',
      requestedDomains: '[]',
      expiresAt: null,
      maxDelegationDepth,
    });
    expect(created.maxDelegationDepth).toBe(maxDelegationDepth);
    expect((await repository.findEnrollmentTokenByHash(tokenHash))?.maxDelegationDepth).toBe(maxDelegationDepth);
    expect((await repository.findEnrollmentTokenById(created.id))?.maxDelegationDepth).toBe(maxDelegationDepth);
  });
});
