// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// The OAuth 2.1 authorization server's records (oauthAuthorizationServerRoutes):
//
// - `oauth_resources`: the MCP servers (RFC 8707 resources) a service registered,
//   with its login page, scopes and branding. One live registration per URL.
// - `oauth_clients`: clients from RFC 7591 dynamic registration. A secret, when
//   there is one, is kept only as its SHA-256.
// - `oauth_authorization_requests`: one /oauth/authorize request from the
//   client's redirect to the code (pending → logged_in → code_issued, or
//   denied / expired).
// - `oauth_agent_bindings`: the Helix-held agent DID acting for one user of one
//   service through one client. One live binding per (client, service, user);
//   a retired binding (its agent was revoked) makes room for a new DID.
// - `oauth_authorization_codes`: one-time codes, kept only as their SHA-256.
// - `oauth_refresh_tokens`: refresh tokens, kept only as their SHA-256 and
//   rotated on every use; a family is one chain of rotations.
//
// The service's user id is never stored: only `serviceUserRef` (consent's
// SHA-256 of service DID and user id). Same (prisma?, sqlite?) driver pattern
// as every other repository (storage/driver-registry.ts).

import type { PrismaClient } from '@prisma/client';
import type { SqliteStore } from '../storage/sqlite.js';
import type { StorageDriverKind } from '../storage/driver-registry.js';
import { createOAuthStorageDriver, type OAuthStorageDriver } from './drivers/oauth.drivers.js';

export const OAUTH_REGISTRATION_POLICIES = ['open', 'allowlist'] as const;
export type OAuthRegistrationPolicy = (typeof OAUTH_REGISTRATION_POLICIES)[number];

export const OAUTH_CLIENT_AUTH_METHODS = ['none', 'client_secret_basic'] as const;
export type OAuthClientAuthMethod = (typeof OAUTH_CLIENT_AUTH_METHODS)[number];

/** pending → logged_in → code_issued; denied by the user, or expired unanswered. A row is never deleted. */
export const OAUTH_AUTHORIZATION_STATUSES = ['pending', 'logged_in', 'code_issued', 'denied', 'expired'] as const;
export type OAuthAuthorizationStatus = (typeof OAUTH_AUTHORIZATION_STATUSES)[number];

export interface OAuthResourceRow {
  id: string;
  /** Canonical RFC 8707 resource URL (the MCP server). */
  resource: string;
  serviceDid: string;
  /** The provider's own login page: the AS sends the browser there with `helix_authorization=<id>`. */
  loginUrl: string;
  displayName: string;
  logoUrl: string | null;
  scopes: string[];
  /** The scopes asked for when a client names none; null means all of `scopes`. */
  defaultScopes: string[] | null;
  registrationPolicy: OAuthRegistrationPolicy;
  /** With `allowlist`, the only clients that may be authorized for this resource. */
  allowedClientIds: string[] | null;
  /** The longest a consent grant for this resource may last, in seconds. */
  grantWindowSeconds: number;
  createdAt: Date;
  updatedAt: Date;
  revokedAt: Date | null;
}

export type NewOAuthResource = Omit<OAuthResourceRow, 'createdAt' | 'updatedAt' | 'revokedAt'>;
export type OAuthResourcePatch = Partial<
  Pick<OAuthResourceRow, 'loginUrl' | 'displayName' | 'logoUrl' | 'scopes' | 'defaultScopes' | 'registrationPolicy' | 'allowedClientIds' | 'grantWindowSeconds'>
>;

export interface OAuthClientRow {
  clientId: string;
  /** SHA-256 (hex) of the client secret; null for a public client. */
  secretHash: string | null;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: OAuthClientAuthMethod;
  grantTypes: string[];
  createdAt: Date;
  lastUsedAt: Date | null;
  disabledAt: Date | null;
}

export type NewOAuthClient = Omit<OAuthClientRow, 'createdAt' | 'lastUsedAt' | 'disabledAt'>;

export interface OAuthAuthorizationRequestRow {
  id: string;
  clientId: string;
  resourceId: string;
  redirectUri: string;
  state: string | null;
  /** The S256 PKCE challenge. */
  codeChallenge: string;
  scopes: string[];
  /** SHA-256 of the browser-binding cookie set at /oauth/authorize. */
  browserTokenHash: string;
  serviceUserRef: string | null;
  agentDid: string | null;
  consentRequestId: string | null;
  status: OAuthAuthorizationStatus;
  expiresAt: Date;
  createdAt: Date;
}

export type NewOAuthAuthorizationRequest = Omit<
  OAuthAuthorizationRequestRow,
  'createdAt' | 'status' | 'serviceUserRef' | 'agentDid' | 'consentRequestId'
>;
export type OAuthAuthorizationRequestPatch = Partial<
  Pick<OAuthAuthorizationRequestRow, 'status' | 'serviceUserRef' | 'agentDid' | 'consentRequestId'>
>;

export interface OAuthAgentBindingRow {
  id: string;
  clientId: string;
  serviceDid: string;
  serviceUserRef: string;
  agentDid: string;
  createdAt: Date;
  retiredAt: Date | null;
}

export type NewOAuthAgentBinding = Omit<OAuthAgentBindingRow, 'createdAt' | 'retiredAt'>;

export interface OAuthAuthorizationCodeRow {
  /** SHA-256 (hex) of the code. */
  codeHash: string;
  authorizationRequestId: string;
  clientId: string;
  resource: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  agentDid: string;
  /** The consent grant (delegation credential id) the code was issued under. */
  grantId: string;
  expiresAt: Date;
  createdAt: Date;
  usedAt: Date | null;
}

export type NewOAuthAuthorizationCode = Omit<OAuthAuthorizationCodeRow, 'createdAt' | 'usedAt'>;

export interface OAuthRefreshTokenRow {
  /** SHA-256 (hex) of the token. */
  tokenHash: string;
  familyId: string;
  clientId: string;
  resource: string;
  agentDid: string;
  grantId: string;
  scopes: string[];
  expiresAt: Date;
  createdAt: Date;
  /** Set when the token was exchanged for its successor; using it again revokes the family. */
  rotatedAt: Date | null;
  revokedAt: Date | null;
  revokedReason: string | null;
}

export type NewOAuthRefreshToken = Omit<OAuthRefreshTokenRow, 'createdAt' | 'rotatedAt' | 'revokedAt' | 'revokedReason'>;

/** The `liveKey` of a binding: one live binding per (client, service, user). */
export const bindingLiveKey = (row: Pick<OAuthAgentBindingRow, 'clientId' | 'serviceDid' | 'serviceUserRef'>): string =>
  `${row.clientId} ${row.serviceDid} ${row.serviceUserRef}`;

function driverKind(prisma?: PrismaClient, sqlite?: SqliteStore): StorageDriverKind {
  if (prisma) return 'postgres';
  if (sqlite) return 'sqlite';
  return 'memory';
}

export class OAuthRepository {
  private readonly driver: OAuthStorageDriver;

  constructor(prisma?: PrismaClient, sqlite?: SqliteStore) {
    this.driver = createOAuthStorageDriver(driverKind(prisma, sqlite), { prisma, sqlite });
  }

  // ------------------------------------------------------------ resources

  /** Null when a live registration for the same resource URL already exists. */
  createResource(row: NewOAuthResource): Promise<OAuthResourceRow | null> {
    return this.driver.createResource(row);
  }

  findResource(id: string): Promise<OAuthResourceRow | null> {
    return this.driver.findResource(id);
  }

  /** The live registration of `resource` (a canonical URL); null when there is none. */
  findLiveResource(resource: string): Promise<OAuthResourceRow | null> {
    return this.driver.findLiveResource(resource);
  }

  /** A service's live registrations, oldest first. */
  listLiveResources(serviceDid: string): Promise<OAuthResourceRow[]> {
    return this.driver.listLiveResources(serviceDid);
  }

  /** Applies `patch` to a live registration; null when it is unknown or revoked. */
  updateResource(id: string, patch: OAuthResourcePatch): Promise<OAuthResourceRow | null> {
    return this.driver.updateResource(id, patch);
  }

  /** Revokes a live registration; false when it already was (or is unknown). */
  revokeResource(id: string, at: Date): Promise<boolean> {
    return this.driver.revokeResource(id, at);
  }

  // ------------------------------------------------------------ clients

  createClient(row: NewOAuthClient): Promise<OAuthClientRow> {
    return this.driver.createClient(row);
  }

  findClient(clientId: string): Promise<OAuthClientRow | null> {
    return this.driver.findClient(clientId);
  }

  /** Records a use (an authorization or a token request). */
  touchClient(clientId: string, at: Date): Promise<void> {
    return this.driver.touchClient(clientId, at);
  }

  /** Disables every enabled client last used (or, never used, created) before `before`; the number disabled. */
  disableIdleClients(before: Date, at: Date): Promise<number> {
    return this.driver.disableIdleClients(before, at);
  }

  // ------------------------------------------------------------ authorization requests

  createAuthorizationRequest(row: NewOAuthAuthorizationRequest): Promise<OAuthAuthorizationRequestRow> {
    return this.driver.createAuthorizationRequest(row);
  }

  findAuthorizationRequest(id: string): Promise<OAuthAuthorizationRequestRow | null> {
    return this.driver.findAuthorizationRequest(id);
  }

  /** Compare-and-set: applies `patch` only while the request is still `from`; null when it moved first. */
  transitionAuthorizationRequest(
    id: string,
    from: OAuthAuthorizationStatus,
    patch: OAuthAuthorizationRequestPatch,
  ): Promise<OAuthAuthorizationRequestRow | null> {
    return this.driver.transitionAuthorizationRequest(id, from, patch);
  }

  /** Marks `expired` every request still pending or logged in whose `expiresAt` is at or before `now`; the number marked. */
  expireAuthorizationRequests(now: Date): Promise<number> {
    return this.driver.expireAuthorizationRequests(now);
  }

  // ------------------------------------------------------------ agent bindings

  /** Null when the (client, service, user) triple already has a live binding (a concurrent first consent won). */
  createBinding(row: NewOAuthAgentBinding): Promise<OAuthAgentBindingRow | null> {
    return this.driver.createBinding(row);
  }

  findBinding(id: string): Promise<OAuthAgentBindingRow | null> {
    return this.driver.findBinding(id);
  }

  findLiveBinding(clientId: string, serviceDid: string, serviceUserRef: string): Promise<OAuthAgentBindingRow | null> {
    return this.driver.findLiveBinding(clientId, serviceDid, serviceUserRef);
  }

  /** The live bindings acting at a service, oldest first. */
  listLiveBindings(serviceDid: string): Promise<OAuthAgentBindingRow[]> {
    return this.driver.listLiveBindings(serviceDid);
  }

  /** The live bindings of one agent DID (at most one, in practice). */
  listLiveBindingsOfAgent(agentDid: string): Promise<OAuthAgentBindingRow[]> {
    return this.driver.listLiveBindingsOfAgent(agentDid);
  }

  /** Retires a live binding; false when it already was (or is unknown). */
  retireBinding(id: string, at: Date): Promise<boolean> {
    return this.driver.retireBinding(id, at);
  }

  // ------------------------------------------------------------ codes

  createCode(row: NewOAuthAuthorizationCode): Promise<OAuthAuthorizationCodeRow> {
    return this.driver.createCode(row);
  }

  findCode(codeHash: string): Promise<OAuthAuthorizationCodeRow | null> {
    return this.driver.findCode(codeHash);
  }

  /** Marks the code used, once: the row as consumed, or null when it is unknown or was used before. */
  consumeCode(codeHash: string, at: Date): Promise<OAuthAuthorizationCodeRow | null> {
    return this.driver.consumeCode(codeHash, at);
  }

  // ------------------------------------------------------------ refresh tokens

  createRefreshToken(row: NewOAuthRefreshToken): Promise<OAuthRefreshTokenRow> {
    return this.driver.createRefreshToken(row);
  }

  findRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRow | null> {
    return this.driver.findRefreshToken(tokenHash);
  }

  /** Marks the token rotated, once, while it is neither rotated nor revoked: the row as rotated, or null. */
  rotateRefreshToken(tokenHash: string, at: Date): Promise<OAuthRefreshTokenRow | null> {
    return this.driver.rotateRefreshToken(tokenHash, at);
  }

  /** Revokes every unrevoked token of a family; the number revoked. */
  revokeFamily(familyId: string, at: Date, reason: string): Promise<number> {
    return this.driver.revokeFamily(familyId, at, reason);
  }

  /** Revokes every unrevoked token issued under a consent grant; the number revoked. */
  revokeFamiliesOfGrant(grantId: string, at: Date, reason: string): Promise<number> {
    return this.driver.revokeFamiliesOfGrant(grantId, at, reason);
  }

  /** Whether any token of the family was revoked (one revocation ends the whole family). */
  isFamilyRevoked(familyId: string): Promise<boolean> {
    return this.driver.isFamilyRevoked(familyId);
  }
}
