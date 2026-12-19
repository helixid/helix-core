// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Storage drivers for OAuthRepository (the OAuth 2.1 authorization server):
// in-memory, Postgres through Prisma, and SQLite.
//
// "One live row" (a resource URL, a binding's (client, service, user)) is a
// nullable unique column (`liveResource`, `liveKey`) that holds the key while
// the row is live and is set to null when it is revoked or retired: NULLs
// never collide, so revoked rows stay and a new live row can be made.

import type { PrismaClient } from '@prisma/client';
import type { SqliteStore } from '../../storage/sqlite.js';
import { sqliteLiteral } from '../../storage/sqlite.js';
import { UnsupportedStorageDriverError, type StorageDriverDeps, type StorageDriverKind } from '../../storage/driver-registry.js';
import {
  bindingLiveKey,
  type NewOAuthAgentBinding,
  type NewOAuthAuthorizationCode,
  type NewOAuthAuthorizationRequest,
  type NewOAuthClient,
  type NewOAuthRefreshToken,
  type NewOAuthResource,
  type OAuthAgentBindingRow,
  type OAuthAuthorizationCodeRow,
  type OAuthAuthorizationRequestPatch,
  type OAuthAuthorizationRequestRow,
  type OAuthAuthorizationStatus,
  type OAuthClientRow,
  type OAuthRefreshTokenRow,
  type OAuthResourcePatch,
  type OAuthResourceRow,
} from '../oauth.repository.js';

export interface OAuthStorageDriver {
  createResource(row: NewOAuthResource): Promise<OAuthResourceRow | null>;
  findResource(id: string): Promise<OAuthResourceRow | null>;
  findLiveResource(resource: string): Promise<OAuthResourceRow | null>;
  listLiveResources(serviceDid: string): Promise<OAuthResourceRow[]>;
  updateResource(id: string, patch: OAuthResourcePatch): Promise<OAuthResourceRow | null>;
  revokeResource(id: string, at: Date): Promise<boolean>;
  createClient(row: NewOAuthClient): Promise<OAuthClientRow>;
  findClient(clientId: string): Promise<OAuthClientRow | null>;
  touchClient(clientId: string, at: Date): Promise<void>;
  disableIdleClients(before: Date, at: Date): Promise<number>;
  createAuthorizationRequest(row: NewOAuthAuthorizationRequest): Promise<OAuthAuthorizationRequestRow>;
  findAuthorizationRequest(id: string): Promise<OAuthAuthorizationRequestRow | null>;
  transitionAuthorizationRequest(id: string, from: OAuthAuthorizationStatus, patch: OAuthAuthorizationRequestPatch): Promise<OAuthAuthorizationRequestRow | null>;
  expireAuthorizationRequests(now: Date): Promise<number>;
  createBinding(row: NewOAuthAgentBinding): Promise<OAuthAgentBindingRow | null>;
  findBinding(id: string): Promise<OAuthAgentBindingRow | null>;
  findLiveBinding(clientId: string, serviceDid: string, serviceUserRef: string): Promise<OAuthAgentBindingRow | null>;
  listLiveBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]>;
  listLiveBindingsOfAgent(agentDid: string): Promise<OAuthAgentBindingRow[]>;
  retireBinding(id: string, at: Date): Promise<boolean>;
  createCode(row: NewOAuthAuthorizationCode): Promise<OAuthAuthorizationCodeRow>;
  findCode(codeHash: string): Promise<OAuthAuthorizationCodeRow | null>;
  consumeCode(codeHash: string, at: Date): Promise<OAuthAuthorizationCodeRow | null>;
  createRefreshToken(row: NewOAuthRefreshToken): Promise<OAuthRefreshTokenRow>;
  findRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRow | null>;
  rotateRefreshToken(tokenHash: string, at: Date): Promise<OAuthRefreshTokenRow | null>;
  revokeFamily(familyId: string, at: Date, reason: string): Promise<number>;
  revokeFamiliesOfGrant(grantId: string, at: Date, reason: string): Promise<number>;
  isFamilyRevoked(familyId: string): Promise<boolean>;
}

/** The authorization statuses `expireAuthorizationRequests` ends: those a browser may still be in the middle of. */
const OPEN_STATUSES: readonly OAuthAuthorizationStatus[] = ['pending', 'logged_in'];

const byCreated = <T extends { createdAt: Date }>(a: T, b: T): number => a.createdAt.getTime() - b.createdAt.getTime();

/** A duplicate key on a unique column: Prisma P2002, or SQLite's constraint error. */
function isUniqueViolation(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === 'P2002' || code === 'SQLITE_CONSTRAINT_UNIQUE' || code === 'SQLITE_CONSTRAINT_PRIMARYKEY') return true;
  return error instanceof Error && /UNIQUE constraint failed/.test(error.message);
}

// ---------------------------------------------------------------- memory

interface MemoryResource extends OAuthResourceRow {
  liveResource: string | null;
}
interface MemoryBinding extends OAuthAgentBindingRow {
  liveKey: string | null;
}

/** A copy of `row` without the internal live-key `column`. */
function omitColumn<T>(row: object, column: string): T {
  const copy: Record<string, unknown> = structuredClone({ ...row });
  delete copy[column];
  return copy as T;
}

const publicResource = (row: MemoryResource): OAuthResourceRow => omitColumn<OAuthResourceRow>(row, 'liveResource');
const publicBinding = (row: MemoryBinding): OAuthAgentBindingRow => omitColumn<OAuthAgentBindingRow>(row, 'liveKey');

export class InMemoryOAuthStorageDriver implements OAuthStorageDriver {
  private readonly resources = new Map<string, MemoryResource>();
  private readonly clients = new Map<string, OAuthClientRow>();
  private readonly requests = new Map<string, OAuthAuthorizationRequestRow>();
  private readonly bindings = new Map<string, MemoryBinding>();
  private readonly codes = new Map<string, OAuthAuthorizationCodeRow>();
  private readonly tokens = new Map<string, OAuthRefreshTokenRow>();
  private tick = 0;

  /** Distinct creation times, so "oldest first" is the insertion order within one millisecond too. */
  private now(): Date {
    this.tick += 1;
    return new Date(Date.now() + this.tick / 1000);
  }

  async createResource(row: NewOAuthResource): Promise<OAuthResourceRow | null> {
    if (this.resources.has(row.id)) throw new Error(`oauth resource already exists: ${row.id}`);
    if ([...this.resources.values()].some((stored) => stored.liveResource === row.resource)) return null;
    const created = this.now();
    const stored: MemoryResource = structuredClone({ ...row, liveResource: row.resource, createdAt: created, updatedAt: created, revokedAt: null });
    this.resources.set(row.id, stored);
    return publicResource(stored);
  }

  async findResource(id: string): Promise<OAuthResourceRow | null> {
    const row = this.resources.get(id);
    return row ? publicResource(row) : null;
  }

  async findLiveResource(resource: string): Promise<OAuthResourceRow | null> {
    const row = [...this.resources.values()].find((stored) => stored.liveResource === resource);
    return row ? publicResource(row) : null;
  }

  async listLiveResources(serviceDid: string): Promise<OAuthResourceRow[]> {
    return [...this.resources.values()]
      .filter((row) => row.serviceDid === serviceDid && row.revokedAt === null)
      .sort(byCreated)
      .map(publicResource);
  }

  async updateResource(id: string, patch: OAuthResourcePatch): Promise<OAuthResourceRow | null> {
    const row = this.resources.get(id);
    if (!row || row.revokedAt !== null) return null;
    const defined = Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined));
    const next: MemoryResource = { ...row, ...structuredClone(defined), updatedAt: this.now() };
    this.resources.set(id, next);
    return publicResource(next);
  }

  async revokeResource(id: string, at: Date): Promise<boolean> {
    const row = this.resources.get(id);
    if (!row || row.revokedAt !== null) return false;
    this.resources.set(id, { ...row, revokedAt: at, liveResource: null, updatedAt: this.now() });
    return true;
  }

  async createClient(row: NewOAuthClient): Promise<OAuthClientRow> {
    if (this.clients.has(row.clientId)) throw new Error(`oauth client already exists: ${row.clientId}`);
    const stored: OAuthClientRow = structuredClone({ ...row, createdAt: this.now(), lastUsedAt: null, disabledAt: null });
    this.clients.set(row.clientId, stored);
    return structuredClone(stored);
  }

  async findClient(clientId: string): Promise<OAuthClientRow | null> {
    const row = this.clients.get(clientId);
    return row ? structuredClone(row) : null;
  }

  async touchClient(clientId: string, at: Date): Promise<void> {
    const row = this.clients.get(clientId);
    if (row) this.clients.set(clientId, { ...row, lastUsedAt: at });
  }

  async disableIdleClients(before: Date, at: Date): Promise<number> {
    const idle = [...this.clients.values()].filter(
      (row) => row.disabledAt === null && (row.lastUsedAt ?? row.createdAt).getTime() < before.getTime(),
    );
    for (const row of idle) this.clients.set(row.clientId, { ...row, disabledAt: at });
    return idle.length;
  }

  async createAuthorizationRequest(row: NewOAuthAuthorizationRequest): Promise<OAuthAuthorizationRequestRow> {
    if (this.requests.has(row.id)) throw new Error(`oauth authorization request already exists: ${row.id}`);
    const stored: OAuthAuthorizationRequestRow = structuredClone({
      ...row,
      status: 'pending',
      serviceUserRef: null,
      agentDid: null,
      consentRequestId: null,
      createdAt: this.now(),
    });
    this.requests.set(row.id, stored);
    return structuredClone(stored);
  }

  async findAuthorizationRequest(id: string): Promise<OAuthAuthorizationRequestRow | null> {
    const row = this.requests.get(id);
    return row ? structuredClone(row) : null;
  }

  async transitionAuthorizationRequest(
    id: string,
    from: OAuthAuthorizationStatus,
    patch: OAuthAuthorizationRequestPatch,
  ): Promise<OAuthAuthorizationRequestRow | null> {
    const row = this.requests.get(id);
    if (!row || row.status !== from) return null;
    const defined = Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined));
    const next = { ...row, ...structuredClone(defined) };
    this.requests.set(id, next);
    return structuredClone(next);
  }

  async expireAuthorizationRequests(now: Date): Promise<number> {
    const late = [...this.requests.values()].filter((row) => OPEN_STATUSES.includes(row.status) && row.expiresAt.getTime() <= now.getTime());
    for (const row of late) this.requests.set(row.id, { ...row, status: 'expired' });
    return late.length;
  }

  async createBinding(row: NewOAuthAgentBinding): Promise<OAuthAgentBindingRow | null> {
    if (this.bindings.has(row.id)) throw new Error(`oauth agent binding already exists: ${row.id}`);
    const liveKey = bindingLiveKey(row);
    if ([...this.bindings.values()].some((stored) => stored.liveKey === liveKey)) return null;
    const stored: MemoryBinding = { ...row, liveKey, createdAt: this.now(), retiredAt: null };
    this.bindings.set(row.id, stored);
    return publicBinding(stored);
  }

  async findBinding(id: string): Promise<OAuthAgentBindingRow | null> {
    const row = this.bindings.get(id);
    return row ? publicBinding(row) : null;
  }

  async findLiveBinding(clientId: string, serviceDid: string, serviceUserRef: string): Promise<OAuthAgentBindingRow | null> {
    const liveKey = bindingLiveKey({ clientId, serviceDid, serviceUserRef });
    const row = [...this.bindings.values()].find((stored) => stored.liveKey === liveKey);
    return row ? publicBinding(row) : null;
  }

  async listLiveBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]> {
    return [...this.bindings.values()].filter((row) => row.serviceDid === serviceDid && row.retiredAt === null).sort(byCreated).map(publicBinding);
  }

  async listLiveBindingsOfAgent(agentDid: string): Promise<OAuthAgentBindingRow[]> {
    return [...this.bindings.values()].filter((row) => row.agentDid === agentDid && row.retiredAt === null).sort(byCreated).map(publicBinding);
  }

  async retireBinding(id: string, at: Date): Promise<boolean> {
    const row = this.bindings.get(id);
    if (!row || row.retiredAt !== null) return false;
    this.bindings.set(id, { ...row, retiredAt: at, liveKey: null });
    return true;
  }

  async createCode(row: NewOAuthAuthorizationCode): Promise<OAuthAuthorizationCodeRow> {
    if (this.codes.has(row.codeHash)) throw new Error('oauth authorization code already exists');
    const stored: OAuthAuthorizationCodeRow = structuredClone({ ...row, createdAt: this.now(), usedAt: null });
    this.codes.set(row.codeHash, stored);
    return structuredClone(stored);
  }

  async findCode(codeHash: string): Promise<OAuthAuthorizationCodeRow | null> {
    const row = this.codes.get(codeHash);
    return row ? structuredClone(row) : null;
  }

  async consumeCode(codeHash: string, at: Date): Promise<OAuthAuthorizationCodeRow | null> {
    const row = this.codes.get(codeHash);
    if (!row || row.usedAt !== null) return null;
    const used = { ...row, usedAt: at };
    this.codes.set(codeHash, used);
    return structuredClone(used);
  }

  async createRefreshToken(row: NewOAuthRefreshToken): Promise<OAuthRefreshTokenRow> {
    if (this.tokens.has(row.tokenHash)) throw new Error('oauth refresh token already exists');
    const stored: OAuthRefreshTokenRow = structuredClone({ ...row, createdAt: this.now(), rotatedAt: null, revokedAt: null, revokedReason: null });
    this.tokens.set(row.tokenHash, stored);
    return structuredClone(stored);
  }

  async findRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRow | null> {
    const row = this.tokens.get(tokenHash);
    return row ? structuredClone(row) : null;
  }

  async rotateRefreshToken(tokenHash: string, at: Date): Promise<OAuthRefreshTokenRow | null> {
    const row = this.tokens.get(tokenHash);
    if (!row || row.rotatedAt !== null || row.revokedAt !== null) return null;
    const rotated = { ...row, rotatedAt: at };
    this.tokens.set(tokenHash, rotated);
    return structuredClone(rotated);
  }

  #revokeWhere(match: (row: OAuthRefreshTokenRow) => boolean, at: Date, reason: string): number {
    const live = [...this.tokens.values()].filter((row) => row.revokedAt === null && match(row));
    for (const row of live) this.tokens.set(row.tokenHash, { ...row, revokedAt: at, revokedReason: reason });
    return live.length;
  }

  async revokeFamily(familyId: string, at: Date, reason: string): Promise<number> {
    return this.#revokeWhere((row) => row.familyId === familyId, at, reason);
  }

  async revokeFamiliesOfGrant(grantId: string, at: Date, reason: string): Promise<number> {
    return this.#revokeWhere((row) => row.grantId === grantId, at, reason);
  }

  async isFamilyRevoked(familyId: string): Promise<boolean> {
    return [...this.tokens.values()].some((row) => row.familyId === familyId && row.revokedAt !== null);
  }
}

// ---------------------------------------------------------------- prisma

interface Delegate {
  create(args: unknown): Promise<unknown>;
  findUnique(args: unknown): Promise<unknown>;
  findFirst(args: unknown): Promise<unknown>;
  findMany(args: unknown): Promise<unknown[]>;
  update(args: unknown): Promise<unknown>;
  updateMany(args: unknown): Promise<{ count: number }>;
}

interface OAuthPrisma {
  oAuthResource: Delegate;
  oAuthClient: Delegate;
  oAuthAuthorizationRequest: Delegate;
  oAuthAgentBinding: Delegate;
  oAuthAuthorizationCode: Delegate;
  oAuthRefreshToken: Delegate;
}

/** Drops the internal live-key column; Json columns come back as stored. */
function withoutLive<T>(value: unknown, column: 'liveResource' | 'liveKey'): T | null {
  return value ? omitColumn<T>(value as object, column) : null;
}

function resourceFromPrisma(value: unknown): OAuthResourceRow | null {
  const row = withoutLive<OAuthResourceRow>(value, 'liveResource');
  if (!row) return null;
  return { ...row, logoUrl: row.logoUrl ?? null, defaultScopes: row.defaultScopes ?? null, allowedClientIds: row.allowedClientIds ?? null };
}

const bindingFromPrisma = (value: unknown): OAuthAgentBindingRow | null => withoutLive<OAuthAgentBindingRow>(value, 'liveKey');
const plain = <T>(value: unknown): T | null => (value ? ({ ...(value as T) }) : null);

/** Prisma's Json columns take undefined (leave unset) rather than null for an absent value. */
const jsonOrUndefined = (value: unknown): unknown => (value === null ? undefined : value);

export class PrismaOAuthStorageDriver implements OAuthStorageDriver {
  private readonly db: OAuthPrisma;

  constructor(prisma: PrismaClient) {
    this.db = prisma as unknown as OAuthPrisma;
  }

  async createResource(row: NewOAuthResource): Promise<OAuthResourceRow | null> {
    try {
      return resourceFromPrisma(
        await this.db.oAuthResource.create({
          data: {
            ...row,
            liveResource: row.resource,
            defaultScopes: jsonOrUndefined(row.defaultScopes),
            allowedClientIds: jsonOrUndefined(row.allowedClientIds),
          },
        }),
      );
    } catch (error) {
      if (isUniqueViolation(error)) return null;
      throw error;
    }
  }

  async findResource(id: string): Promise<OAuthResourceRow | null> {
    return resourceFromPrisma(await this.db.oAuthResource.findUnique({ where: { id } }));
  }

  async findLiveResource(resource: string): Promise<OAuthResourceRow | null> {
    return resourceFromPrisma(await this.db.oAuthResource.findUnique({ where: { liveResource: resource } }));
  }

  async listLiveResources(serviceDid: string): Promise<OAuthResourceRow[]> {
    const rows = await this.db.oAuthResource.findMany({ where: { serviceDid, revokedAt: null }, orderBy: { createdAt: 'asc' } });
    return rows.map((row) => resourceFromPrisma(row)!);
  }

  async updateResource(id: string, patch: OAuthResourcePatch): Promise<OAuthResourceRow | null> {
    const data: Record<string, unknown> = Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined));
    // A nullable Json column is cleared with Prisma's DbNull, not null: keep "absent" as undefined and store the rest.
    for (const column of ['defaultScopes', 'allowedClientIds'] as const) {
      if (data[column] === null) data[column] = (await import('@prisma/client')).Prisma.DbNull;
    }
    const { count } = await this.db.oAuthResource.updateMany({ where: { id, revokedAt: null }, data });
    return count === 1 ? this.findResource(id) : null;
  }

  async revokeResource(id: string, at: Date): Promise<boolean> {
    const { count } = await this.db.oAuthResource.updateMany({ where: { id, revokedAt: null }, data: { revokedAt: at, liveResource: null } });
    return count === 1;
  }

  async createClient(row: NewOAuthClient): Promise<OAuthClientRow> {
    return plain<OAuthClientRow>(await this.db.oAuthClient.create({ data: row }))!;
  }

  async findClient(clientId: string): Promise<OAuthClientRow | null> {
    return plain<OAuthClientRow>(await this.db.oAuthClient.findUnique({ where: { clientId } }));
  }

  async touchClient(clientId: string, at: Date): Promise<void> {
    await this.db.oAuthClient.updateMany({ where: { clientId }, data: { lastUsedAt: at } });
  }

  async disableIdleClients(before: Date, at: Date): Promise<number> {
    const { count } = await this.db.oAuthClient.updateMany({
      where: {
        disabledAt: null,
        OR: [{ lastUsedAt: { lt: before } }, { lastUsedAt: null, createdAt: { lt: before } }],
      },
      data: { disabledAt: at },
    });
    return count;
  }

  async createAuthorizationRequest(row: NewOAuthAuthorizationRequest): Promise<OAuthAuthorizationRequestRow> {
    return plain<OAuthAuthorizationRequestRow>(await this.db.oAuthAuthorizationRequest.create({ data: { ...row, status: 'pending' } }))!;
  }

  async findAuthorizationRequest(id: string): Promise<OAuthAuthorizationRequestRow | null> {
    return plain<OAuthAuthorizationRequestRow>(await this.db.oAuthAuthorizationRequest.findUnique({ where: { id } }));
  }

  async transitionAuthorizationRequest(
    id: string,
    from: OAuthAuthorizationStatus,
    patch: OAuthAuthorizationRequestPatch,
  ): Promise<OAuthAuthorizationRequestRow | null> {
    const data = Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined));
    const { count } = await this.db.oAuthAuthorizationRequest.updateMany({ where: { id, status: from }, data });
    return count === 1 ? this.findAuthorizationRequest(id) : null;
  }

  async expireAuthorizationRequests(now: Date): Promise<number> {
    const { count } = await this.db.oAuthAuthorizationRequest.updateMany({
      where: { status: { in: [...OPEN_STATUSES] }, expiresAt: { lte: now } },
      data: { status: 'expired' },
    });
    return count;
  }

  async createBinding(row: NewOAuthAgentBinding): Promise<OAuthAgentBindingRow | null> {
    try {
      return bindingFromPrisma(await this.db.oAuthAgentBinding.create({ data: { ...row, liveKey: bindingLiveKey(row) } }));
    } catch (error) {
      if (isUniqueViolation(error)) return null;
      throw error;
    }
  }

  async findBinding(id: string): Promise<OAuthAgentBindingRow | null> {
    return bindingFromPrisma(await this.db.oAuthAgentBinding.findUnique({ where: { id } }));
  }

  async findLiveBinding(clientId: string, serviceDid: string, serviceUserRef: string): Promise<OAuthAgentBindingRow | null> {
    return bindingFromPrisma(
      await this.db.oAuthAgentBinding.findUnique({ where: { liveKey: bindingLiveKey({ clientId, serviceDid, serviceUserRef }) } }),
    );
  }

  async listLiveBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]> {
    const rows = await this.db.oAuthAgentBinding.findMany({ where: { serviceDid, retiredAt: null }, orderBy: { createdAt: 'asc' } });
    return rows.map((row) => bindingFromPrisma(row)!);
  }

  async listLiveBindingsOfAgent(agentDid: string): Promise<OAuthAgentBindingRow[]> {
    const rows = await this.db.oAuthAgentBinding.findMany({ where: { agentDid, retiredAt: null }, orderBy: { createdAt: 'asc' } });
    return rows.map((row) => bindingFromPrisma(row)!);
  }

  async retireBinding(id: string, at: Date): Promise<boolean> {
    const { count } = await this.db.oAuthAgentBinding.updateMany({ where: { id, retiredAt: null }, data: { retiredAt: at, liveKey: null } });
    return count === 1;
  }

  async createCode(row: NewOAuthAuthorizationCode): Promise<OAuthAuthorizationCodeRow> {
    return plain<OAuthAuthorizationCodeRow>(await this.db.oAuthAuthorizationCode.create({ data: row }))!;
  }

  async findCode(codeHash: string): Promise<OAuthAuthorizationCodeRow | null> {
    return plain<OAuthAuthorizationCodeRow>(await this.db.oAuthAuthorizationCode.findUnique({ where: { codeHash } }));
  }

  async consumeCode(codeHash: string, at: Date): Promise<OAuthAuthorizationCodeRow | null> {
    const { count } = await this.db.oAuthAuthorizationCode.updateMany({ where: { codeHash, usedAt: null }, data: { usedAt: at } });
    return count === 1 ? this.findCode(codeHash) : null;
  }

  async createRefreshToken(row: NewOAuthRefreshToken): Promise<OAuthRefreshTokenRow> {
    return plain<OAuthRefreshTokenRow>(await this.db.oAuthRefreshToken.create({ data: row }))!;
  }

  async findRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRow | null> {
    return plain<OAuthRefreshTokenRow>(await this.db.oAuthRefreshToken.findUnique({ where: { tokenHash } }));
  }

  async rotateRefreshToken(tokenHash: string, at: Date): Promise<OAuthRefreshTokenRow | null> {
    const { count } = await this.db.oAuthRefreshToken.updateMany({ where: { tokenHash, rotatedAt: null, revokedAt: null }, data: { rotatedAt: at } });
    return count === 1 ? this.findRefreshToken(tokenHash) : null;
  }

  async revokeFamily(familyId: string, at: Date, reason: string): Promise<number> {
    return (await this.db.oAuthRefreshToken.updateMany({ where: { familyId, revokedAt: null }, data: { revokedAt: at, revokedReason: reason } })).count;
  }

  async revokeFamiliesOfGrant(grantId: string, at: Date, reason: string): Promise<number> {
    return (await this.db.oAuthRefreshToken.updateMany({ where: { grantId, revokedAt: null }, data: { revokedAt: at, revokedReason: reason } })).count;
  }

  async isFamilyRevoked(familyId: string): Promise<boolean> {
    return (await this.db.oAuthRefreshToken.findFirst({ where: { familyId, revokedAt: { not: null } }, select: { tokenHash: true } })) !== null;
  }
}

// ---------------------------------------------------------------- sqlite

export const OAUTH_SQLITE_DDL = `
CREATE TABLE IF NOT EXISTS oauth_resources (
  id TEXT PRIMARY KEY,
  resource TEXT NOT NULL,
  live_resource TEXT UNIQUE,
  service_did TEXT NOT NULL,
  login_url TEXT NOT NULL,
  display_name TEXT NOT NULL,
  logo_url TEXT,
  scopes TEXT NOT NULL,
  default_scopes TEXT,
  registration_policy TEXT NOT NULL,
  allowed_client_ids TEXT,
  grant_window_seconds INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_resources_service ON oauth_resources(service_did);
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  secret_hash TEXT,
  client_name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL,
  grant_types TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  disabled_at TEXT
);
CREATE TABLE IF NOT EXISTS oauth_authorization_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  state TEXT,
  code_challenge TEXT NOT NULL,
  scopes TEXT NOT NULL,
  browser_token_hash TEXT NOT NULL,
  service_user_ref TEXT,
  agent_did TEXT,
  consent_request_id TEXT,
  status TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_authorization_requests_open ON oauth_authorization_requests(status, expires_at);
CREATE TABLE IF NOT EXISTS oauth_agent_bindings (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  service_did TEXT NOT NULL,
  service_user_ref TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  live_key TEXT UNIQUE,
  created_at TEXT NOT NULL,
  retired_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_agent_bindings_service ON oauth_agent_bindings(service_did);
CREATE INDEX IF NOT EXISTS idx_oauth_agent_bindings_agent ON oauth_agent_bindings(agent_did);
CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
  code_hash TEXT PRIMARY KEY,
  authorization_request_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scopes TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT
);
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  rotated_at TEXT,
  revoked_at TEXT,
  revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_family ON oauth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_grant ON oauth_refresh_tokens(grant_id);
`;

type SqliteRow = Record<string, string | number | null>;

const date = (value: string | number | null | undefined): Date | null => (value === null || value === undefined ? null : new Date(String(value)));
const json = <T>(value: string | number | null | undefined): T | null => (value === null || value === undefined ? null : (JSON.parse(String(value)) as T));
const text = (value: string | number | null | undefined): string | null => (value === null || value === undefined ? null : String(value));
const jsonLiteral = (value: unknown): string => sqliteLiteral(value === null || value === undefined ? null : JSON.stringify(value));

function resourceFromSqlite(row: SqliteRow | undefined): OAuthResourceRow | null {
  if (!row) return null;
  return {
    id: row['id'] as string,
    resource: row['resource'] as string,
    serviceDid: row['service_did'] as string,
    loginUrl: row['login_url'] as string,
    displayName: row['display_name'] as string,
    logoUrl: text(row['logo_url']),
    scopes: json<string[]>(row['scopes'])!,
    defaultScopes: json<string[]>(row['default_scopes']),
    registrationPolicy: row['registration_policy'] as OAuthResourceRow['registrationPolicy'],
    allowedClientIds: json<string[]>(row['allowed_client_ids']),
    grantWindowSeconds: Number(row['grant_window_seconds']),
    createdAt: date(row['created_at'])!,
    updatedAt: date(row['updated_at'])!,
    revokedAt: date(row['revoked_at']),
  };
}

function clientFromSqlite(row: SqliteRow | undefined): OAuthClientRow | null {
  if (!row) return null;
  return {
    clientId: row['client_id'] as string,
    secretHash: text(row['secret_hash']),
    clientName: row['client_name'] as string,
    redirectUris: json<string[]>(row['redirect_uris'])!,
    tokenEndpointAuthMethod: row['token_endpoint_auth_method'] as OAuthClientRow['tokenEndpointAuthMethod'],
    grantTypes: json<string[]>(row['grant_types'])!,
    createdAt: date(row['created_at'])!,
    lastUsedAt: date(row['last_used_at']),
    disabledAt: date(row['disabled_at']),
  };
}

function requestFromSqlite(row: SqliteRow | undefined): OAuthAuthorizationRequestRow | null {
  if (!row) return null;
  return {
    id: row['id'] as string,
    clientId: row['client_id'] as string,
    resourceId: row['resource_id'] as string,
    redirectUri: row['redirect_uri'] as string,
    state: text(row['state']),
    codeChallenge: row['code_challenge'] as string,
    scopes: json<string[]>(row['scopes'])!,
    browserTokenHash: row['browser_token_hash'] as string,
    serviceUserRef: text(row['service_user_ref']),
    agentDid: text(row['agent_did']),
    consentRequestId: text(row['consent_request_id']),
    status: row['status'] as OAuthAuthorizationStatus,
    expiresAt: date(row['expires_at'])!,
    createdAt: date(row['created_at'])!,
  };
}

function bindingFromSqlite(row: SqliteRow | undefined): OAuthAgentBindingRow | null {
  if (!row) return null;
  return {
    id: row['id'] as string,
    clientId: row['client_id'] as string,
    serviceDid: row['service_did'] as string,
    serviceUserRef: row['service_user_ref'] as string,
    agentDid: row['agent_did'] as string,
    createdAt: date(row['created_at'])!,
    retiredAt: date(row['retired_at']),
  };
}

function codeFromSqlite(row: SqliteRow | undefined): OAuthAuthorizationCodeRow | null {
  if (!row) return null;
  return {
    codeHash: row['code_hash'] as string,
    authorizationRequestId: row['authorization_request_id'] as string,
    clientId: row['client_id'] as string,
    resource: row['resource'] as string,
    redirectUri: row['redirect_uri'] as string,
    codeChallenge: row['code_challenge'] as string,
    scopes: json<string[]>(row['scopes'])!,
    agentDid: row['agent_did'] as string,
    grantId: row['grant_id'] as string,
    expiresAt: date(row['expires_at'])!,
    createdAt: date(row['created_at'])!,
    usedAt: date(row['used_at']),
  };
}

function tokenFromSqlite(row: SqliteRow | undefined): OAuthRefreshTokenRow | null {
  if (!row) return null;
  return {
    tokenHash: row['token_hash'] as string,
    familyId: row['family_id'] as string,
    clientId: row['client_id'] as string,
    resource: row['resource'] as string,
    agentDid: row['agent_did'] as string,
    grantId: row['grant_id'] as string,
    scopes: json<string[]>(row['scopes'])!,
    expiresAt: date(row['expires_at'])!,
    createdAt: date(row['created_at'])!,
    rotatedAt: date(row['rotated_at']),
    revokedAt: date(row['revoked_at']),
    revokedReason: text(row['revoked_reason']),
  };
}

const RESOURCE_COLUMNS: Record<keyof OAuthResourcePatch, string> = {
  loginUrl: 'login_url',
  displayName: 'display_name',
  logoUrl: 'logo_url',
  scopes: 'scopes',
  defaultScopes: 'default_scopes',
  registrationPolicy: 'registration_policy',
  allowedClientIds: 'allowed_client_ids',
  grantWindowSeconds: 'grant_window_seconds',
};
const RESOURCE_JSON = new Set<string>(['scopes', 'defaultScopes', 'allowedClientIds']);

const REQUEST_COLUMNS: Record<keyof OAuthAuthorizationRequestPatch, string> = {
  status: 'status',
  serviceUserRef: 'service_user_ref',
  agentDid: 'agent_did',
  consentRequestId: 'consent_request_id',
};

function sets(patch: Record<string, unknown>, columns: Record<string, string>, jsonFields: ReadonlySet<string> = new Set()): string {
  return Object.entries(patch)
    .filter(([, value]) => value !== undefined)
    .map(([field, value]) => `${columns[field]} = ${jsonFields.has(field) ? jsonLiteral(value) : sqliteLiteral(value)}`)
    .join(', ');
}

/** An ISO time a millisecond apart from the previous one this process wrote, so creation order survives equal clocks. */
let lastSqliteCreated = 0;
function sqliteCreatedAt(): Date {
  lastSqliteCreated = Math.max(Date.now(), lastSqliteCreated + 1);
  return new Date(lastSqliteCreated);
}

const placeholders = (status: readonly string[]): string => status.map((value) => sqliteLiteral(value)).join(', ');

export class SqliteOAuthStorageDriver implements OAuthStorageDriver {
  constructor(private readonly sqlite: SqliteStore) {
    this.sqlite.execute(OAUTH_SQLITE_DDL);
  }

  #one<T>(sql: string, map: (row: SqliteRow | undefined) => T | null): T | null {
    return map(this.sqlite.query<SqliteRow>(sql)[0]);
  }

  #insert(sql: string): boolean {
    try {
      this.sqlite.execute(sql);
      return true;
    } catch (error) {
      if (isUniqueViolation(error)) return false;
      throw error;
    }
  }

  async createResource(row: NewOAuthResource): Promise<OAuthResourceRow | null> {
    const created = sqliteCreatedAt();
    const inserted = this.#insert(`
      INSERT INTO oauth_resources (id, resource, live_resource, service_did, login_url, display_name, logo_url, scopes, default_scopes,
        registration_policy, allowed_client_ids, grant_window_seconds, created_at, updated_at, revoked_at)
      VALUES (${sqliteLiteral(row.id)}, ${sqliteLiteral(row.resource)}, ${sqliteLiteral(row.resource)}, ${sqliteLiteral(row.serviceDid)},
        ${sqliteLiteral(row.loginUrl)}, ${sqliteLiteral(row.displayName)}, ${sqliteLiteral(row.logoUrl)}, ${jsonLiteral(row.scopes)},
        ${jsonLiteral(row.defaultScopes)}, ${sqliteLiteral(row.registrationPolicy)}, ${jsonLiteral(row.allowedClientIds)},
        ${sqliteLiteral(row.grantWindowSeconds)}, ${sqliteLiteral(created)}, ${sqliteLiteral(created)}, NULL)
    `);
    if (!inserted) {
      // A duplicate id is a caller bug, not "already registered": only the live URL may collide quietly.
      if (this.#one(`SELECT * FROM oauth_resources WHERE id = ${sqliteLiteral(row.id)}`, resourceFromSqlite)) throw new Error(`oauth resource already exists: ${row.id}`);
      return null;
    }
    return this.findResource(row.id);
  }

  async findResource(id: string): Promise<OAuthResourceRow | null> {
    return this.#one(`SELECT * FROM oauth_resources WHERE id = ${sqliteLiteral(id)} LIMIT 1`, resourceFromSqlite);
  }

  async findLiveResource(resource: string): Promise<OAuthResourceRow | null> {
    return this.#one(`SELECT * FROM oauth_resources WHERE live_resource = ${sqliteLiteral(resource)} LIMIT 1`, resourceFromSqlite);
  }

  async listLiveResources(serviceDid: string): Promise<OAuthResourceRow[]> {
    return this.sqlite
      .query<SqliteRow>(`SELECT * FROM oauth_resources WHERE service_did = ${sqliteLiteral(serviceDid)} AND revoked_at IS NULL ORDER BY created_at ASC`)
      .map((row) => resourceFromSqlite(row)!);
  }

  async updateResource(id: string, patch: OAuthResourcePatch): Promise<OAuthResourceRow | null> {
    const assignments = [sets(patch, RESOURCE_COLUMNS, RESOURCE_JSON), `updated_at = ${sqliteLiteral(sqliteCreatedAt())}`].filter(Boolean).join(', ');
    const { changes } = this.sqlite.run(`UPDATE oauth_resources SET ${assignments} WHERE id = ${sqliteLiteral(id)} AND revoked_at IS NULL`);
    return changes === 1 ? this.findResource(id) : null;
  }

  async revokeResource(id: string, at: Date): Promise<boolean> {
    const { changes } = this.sqlite.run(
      `UPDATE oauth_resources SET revoked_at = ${sqliteLiteral(at)}, live_resource = NULL, updated_at = ${sqliteLiteral(sqliteCreatedAt())}
       WHERE id = ${sqliteLiteral(id)} AND revoked_at IS NULL`,
    );
    return changes === 1;
  }

  async createClient(row: NewOAuthClient): Promise<OAuthClientRow> {
    this.sqlite.execute(`
      INSERT INTO oauth_clients (client_id, secret_hash, client_name, redirect_uris, token_endpoint_auth_method, grant_types, created_at, last_used_at, disabled_at)
      VALUES (${sqliteLiteral(row.clientId)}, ${sqliteLiteral(row.secretHash)}, ${sqliteLiteral(row.clientName)}, ${jsonLiteral(row.redirectUris)},
        ${sqliteLiteral(row.tokenEndpointAuthMethod)}, ${jsonLiteral(row.grantTypes)}, ${sqliteLiteral(sqliteCreatedAt())}, NULL, NULL)
    `);
    return (await this.findClient(row.clientId))!;
  }

  async findClient(clientId: string): Promise<OAuthClientRow | null> {
    return this.#one(`SELECT * FROM oauth_clients WHERE client_id = ${sqliteLiteral(clientId)} LIMIT 1`, clientFromSqlite);
  }

  async touchClient(clientId: string, at: Date): Promise<void> {
    this.sqlite.run(`UPDATE oauth_clients SET last_used_at = ${sqliteLiteral(at)} WHERE client_id = ${sqliteLiteral(clientId)}`);
  }

  async disableIdleClients(before: Date, at: Date): Promise<number> {
    return this.sqlite.run(
      `UPDATE oauth_clients SET disabled_at = ${sqliteLiteral(at)}
       WHERE disabled_at IS NULL AND COALESCE(last_used_at, created_at) < ${sqliteLiteral(before)}`,
    ).changes;
  }

  async createAuthorizationRequest(row: NewOAuthAuthorizationRequest): Promise<OAuthAuthorizationRequestRow> {
    this.sqlite.execute(`
      INSERT INTO oauth_authorization_requests (id, client_id, resource_id, redirect_uri, state, code_challenge, scopes, browser_token_hash,
        service_user_ref, agent_did, consent_request_id, status, expires_at, created_at)
      VALUES (${sqliteLiteral(row.id)}, ${sqliteLiteral(row.clientId)}, ${sqliteLiteral(row.resourceId)}, ${sqliteLiteral(row.redirectUri)},
        ${sqliteLiteral(row.state)}, ${sqliteLiteral(row.codeChallenge)}, ${jsonLiteral(row.scopes)}, ${sqliteLiteral(row.browserTokenHash)},
        NULL, NULL, NULL, 'pending', ${sqliteLiteral(row.expiresAt)}, ${sqliteLiteral(sqliteCreatedAt())})
    `);
    return (await this.findAuthorizationRequest(row.id))!;
  }

  async findAuthorizationRequest(id: string): Promise<OAuthAuthorizationRequestRow | null> {
    return this.#one(`SELECT * FROM oauth_authorization_requests WHERE id = ${sqliteLiteral(id)} LIMIT 1`, requestFromSqlite);
  }

  async transitionAuthorizationRequest(
    id: string,
    from: OAuthAuthorizationStatus,
    patch: OAuthAuthorizationRequestPatch,
  ): Promise<OAuthAuthorizationRequestRow | null> {
    const assignments = sets(patch, REQUEST_COLUMNS) || `status = ${sqliteLiteral(from)}`;
    const { changes } = this.sqlite.run(
      `UPDATE oauth_authorization_requests SET ${assignments} WHERE id = ${sqliteLiteral(id)} AND status = ${sqliteLiteral(from)}`,
    );
    return changes === 1 ? this.findAuthorizationRequest(id) : null;
  }

  async expireAuthorizationRequests(now: Date): Promise<number> {
    return this.sqlite.run(
      `UPDATE oauth_authorization_requests SET status = 'expired'
       WHERE status IN (${placeholders(OPEN_STATUSES)}) AND expires_at <= ${sqliteLiteral(now)}`,
    ).changes;
  }

  async createBinding(row: NewOAuthAgentBinding): Promise<OAuthAgentBindingRow | null> {
    const inserted = this.#insert(`
      INSERT INTO oauth_agent_bindings (id, client_id, service_did, service_user_ref, agent_did, live_key, created_at, retired_at)
      VALUES (${sqliteLiteral(row.id)}, ${sqliteLiteral(row.clientId)}, ${sqliteLiteral(row.serviceDid)}, ${sqliteLiteral(row.serviceUserRef)},
        ${sqliteLiteral(row.agentDid)}, ${sqliteLiteral(bindingLiveKey(row))}, ${sqliteLiteral(sqliteCreatedAt())}, NULL)
    `);
    if (!inserted) {
      if (this.#one(`SELECT * FROM oauth_agent_bindings WHERE id = ${sqliteLiteral(row.id)}`, bindingFromSqlite)) throw new Error(`oauth agent binding already exists: ${row.id}`);
      return null;
    }
    return this.findBinding(row.id);
  }

  async findBinding(id: string): Promise<OAuthAgentBindingRow | null> {
    return this.#one(`SELECT * FROM oauth_agent_bindings WHERE id = ${sqliteLiteral(id)} LIMIT 1`, bindingFromSqlite);
  }

  async findLiveBinding(clientId: string, serviceDid: string, serviceUserRef: string): Promise<OAuthAgentBindingRow | null> {
    const liveKey = bindingLiveKey({ clientId, serviceDid, serviceUserRef });
    return this.#one(`SELECT * FROM oauth_agent_bindings WHERE live_key = ${sqliteLiteral(liveKey)} LIMIT 1`, bindingFromSqlite);
  }

  async listLiveBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]> {
    return this.sqlite
      .query<SqliteRow>(`SELECT * FROM oauth_agent_bindings WHERE service_did = ${sqliteLiteral(serviceDid)} AND retired_at IS NULL ORDER BY created_at ASC`)
      .map((row) => bindingFromSqlite(row)!);
  }

  async listLiveBindingsOfAgent(agentDid: string): Promise<OAuthAgentBindingRow[]> {
    return this.sqlite
      .query<SqliteRow>(`SELECT * FROM oauth_agent_bindings WHERE agent_did = ${sqliteLiteral(agentDid)} AND retired_at IS NULL ORDER BY created_at ASC`)
      .map((row) => bindingFromSqlite(row)!);
  }

  async retireBinding(id: string, at: Date): Promise<boolean> {
    const { changes } = this.sqlite.run(
      `UPDATE oauth_agent_bindings SET retired_at = ${sqliteLiteral(at)}, live_key = NULL WHERE id = ${sqliteLiteral(id)} AND retired_at IS NULL`,
    );
    return changes === 1;
  }

  async createCode(row: NewOAuthAuthorizationCode): Promise<OAuthAuthorizationCodeRow> {
    this.sqlite.execute(`
      INSERT INTO oauth_authorization_codes (code_hash, authorization_request_id, client_id, resource, redirect_uri, code_challenge, scopes,
        agent_did, grant_id, expires_at, created_at, used_at)
      VALUES (${sqliteLiteral(row.codeHash)}, ${sqliteLiteral(row.authorizationRequestId)}, ${sqliteLiteral(row.clientId)}, ${sqliteLiteral(row.resource)},
        ${sqliteLiteral(row.redirectUri)}, ${sqliteLiteral(row.codeChallenge)}, ${jsonLiteral(row.scopes)}, ${sqliteLiteral(row.agentDid)},
        ${sqliteLiteral(row.grantId)}, ${sqliteLiteral(row.expiresAt)}, ${sqliteLiteral(sqliteCreatedAt())}, NULL)
    `);
    return (await this.findCode(row.codeHash))!;
  }

  async findCode(codeHash: string): Promise<OAuthAuthorizationCodeRow | null> {
    return this.#one(`SELECT * FROM oauth_authorization_codes WHERE code_hash = ${sqliteLiteral(codeHash)} LIMIT 1`, codeFromSqlite);
  }

  async consumeCode(codeHash: string, at: Date): Promise<OAuthAuthorizationCodeRow | null> {
    const { changes } = this.sqlite.run(
      `UPDATE oauth_authorization_codes SET used_at = ${sqliteLiteral(at)} WHERE code_hash = ${sqliteLiteral(codeHash)} AND used_at IS NULL`,
    );
    return changes === 1 ? this.findCode(codeHash) : null;
  }

  async createRefreshToken(row: NewOAuthRefreshToken): Promise<OAuthRefreshTokenRow> {
    this.sqlite.execute(`
      INSERT INTO oauth_refresh_tokens (token_hash, family_id, client_id, resource, agent_did, grant_id, scopes, expires_at, created_at,
        rotated_at, revoked_at, revoked_reason)
      VALUES (${sqliteLiteral(row.tokenHash)}, ${sqliteLiteral(row.familyId)}, ${sqliteLiteral(row.clientId)}, ${sqliteLiteral(row.resource)},
        ${sqliteLiteral(row.agentDid)}, ${sqliteLiteral(row.grantId)}, ${jsonLiteral(row.scopes)}, ${sqliteLiteral(row.expiresAt)},
        ${sqliteLiteral(sqliteCreatedAt())}, NULL, NULL, NULL)
    `);
    return (await this.findRefreshToken(row.tokenHash))!;
  }

  async findRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRow | null> {
    return this.#one(`SELECT * FROM oauth_refresh_tokens WHERE token_hash = ${sqliteLiteral(tokenHash)} LIMIT 1`, tokenFromSqlite);
  }

  async rotateRefreshToken(tokenHash: string, at: Date): Promise<OAuthRefreshTokenRow | null> {
    const { changes } = this.sqlite.run(
      `UPDATE oauth_refresh_tokens SET rotated_at = ${sqliteLiteral(at)}
       WHERE token_hash = ${sqliteLiteral(tokenHash)} AND rotated_at IS NULL AND revoked_at IS NULL`,
    );
    return changes === 1 ? this.findRefreshToken(tokenHash) : null;
  }

  async revokeFamily(familyId: string, at: Date, reason: string): Promise<number> {
    return this.sqlite.run(
      `UPDATE oauth_refresh_tokens SET revoked_at = ${sqliteLiteral(at)}, revoked_reason = ${sqliteLiteral(reason)}
       WHERE family_id = ${sqliteLiteral(familyId)} AND revoked_at IS NULL`,
    ).changes;
  }

  async revokeFamiliesOfGrant(grantId: string, at: Date, reason: string): Promise<number> {
    return this.sqlite.run(
      `UPDATE oauth_refresh_tokens SET revoked_at = ${sqliteLiteral(at)}, revoked_reason = ${sqliteLiteral(reason)}
       WHERE grant_id = ${sqliteLiteral(grantId)} AND revoked_at IS NULL`,
    ).changes;
  }

  async isFamilyRevoked(familyId: string): Promise<boolean> {
    return this.sqlite.query(`SELECT 1 FROM oauth_refresh_tokens WHERE family_id = ${sqliteLiteral(familyId)} AND revoked_at IS NOT NULL LIMIT 1`).length > 0;
  }
}

// ---------------------------------------------------------------- factory

export function createOAuthStorageDriver(kind: StorageDriverKind, deps: StorageDriverDeps): OAuthStorageDriver {
  switch (kind) {
    case 'postgres':
      if (!deps.prisma) throw new Error("createOAuthStorageDriver('postgres') requires deps.prisma");
      return new PrismaOAuthStorageDriver(deps.prisma as PrismaClient);
    case 'sqlite':
      if (!deps.sqlite) throw new Error("createOAuthStorageDriver('sqlite') requires deps.sqlite");
      return new SqliteOAuthStorageDriver(deps.sqlite as SqliteStore);
    case 'memory':
      return new InMemoryOAuthStorageDriver();
    default: {
      const _exhaustive: never = kind;
      throw new UnsupportedStorageDriverError('OAuthRepository', _exhaustive);
    }
  }
}
