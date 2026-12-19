// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// KYA-OS story L3-H. The consent records, public facts only:
//
// - `user_keys`: one pairwise did:key per (service, service user) per consent
//   cycle. The private half is in the KeyStore (stories rule 8), never here;
//   this row keeps the DID string, which outlives the key (crypto-shredding).
// - `consent_requests`: the unsigned grant a service submitted, and what
//   became of it: pending, approved (it then names the grant the user
//   signed), denied or expired. A row is never deleted.
//
// The grant the user signed is a credential like any other. The
// `user_consents` table of earlier versions stays, and nothing new is
// written to it.
//
// The service's user id is never stored: only `serviceUserRef`, a SHA-256 of
// (service DID, service user id). Same (prisma?, sqlite?) driver pattern as
// every other repository (storage/driver-registry.ts).

import type { PrismaClient } from '@prisma/client';
import type { SqliteStore } from '../storage/sqlite.js';
import type { StorageDriverKind } from '../storage/driver-registry.js';
import { createConsentStorageDriver, type ConsentStorageDriver } from './drivers/consent.drivers.js';

/** `denied` is a decline by the user; `expired` a request nobody answered in time. A request row is never deleted. */
export const CONSENT_REQUEST_STATUSES = ['pending', 'approved', 'denied', 'expired'] as const;
export type ConsentRequestStatus = (typeof CONSENT_REQUEST_STATUSES)[number];

/** The root DelegationCredential a service submits, unsigned: SPEC.md §6.10 members a service can fill. */
export interface UnsignedRootGrant {
  invoker: string;
  invocationTarget: string;
  parentCapability: string;
  allowedAction: string[];
  caveats?: Array<Record<string, unknown>> | undefined;
  /** The longest the user may allow: the grant's `validUntil` when the user chooses that. */
  validUntil: string;
}

/** How the page is branded as the service. */
export interface ConsentDisplay {
  serviceName?: string | undefined;
  logoUrl?: string | undefined;
  agentName?: string | undefined;
  /**
   * A request Helix made itself for an OAuth client (the OAuth authorization
   * server): the client as it registered, never verified, and the host the
   * browser returns to. Only such a request opens without a consent pass.
   */
  client?: ConsentClientDisplay | undefined;
}

/** An OAuth client as the consent page names it. */
export interface ConsentClientDisplay {
  name: string;
  redirectHost: string;
  verified: false;
}

export interface ConsentRequestRow {
  id: string;
  serviceDid: string;
  serviceUserRef: string;
  agentDid: string;
  grant: UnsignedRootGrant;
  /** `sha256:<hex>` over the JCS of `grant`: what the page shows and the click names. */
  grantDigest: string;
  windowUntil: Date;
  /** No longer used (a grant is never renewed): always null. The column stays. */
  hopLifetimeSeconds: number | null;
  display: ConsentDisplay | null;
  returnUrl: string | null;
  status: ConsentRequestStatus;
  /** SHA-256 of the page session token, set when the page is shown; null until then. */
  pageTokenHash: string | null;
  expiresAt: Date;
  createdAt: Date;
  decidedAt: Date | null;
  /** The id of the grant the user signed, once approved. */
  consentId: string | null;
  /**
   * SHA-256 of the challenge's start reference the service sent, so the agent
   * that got that challenge can ask about this request; null for a request
   * made without one.
   */
  challengeRefHash: string | null;
  /**
   * The agent's own label for the person it acts for, filed when the agent
   * picked up the grant this request led to: a SHA-256 salted with the agent's
   * DID, so equal labels at different agents never match. Null until filed.
   */
  agentLabelHash: string | null;
}

export type NewConsentRequest = Omit<ConsentRequestRow, 'createdAt' | 'decidedAt' | 'consentId' | 'pageTokenHash' | 'status' | 'agentLabelHash'>;
export type ConsentRequestPatch = Partial<Pick<ConsentRequestRow, 'status' | 'pageTokenHash' | 'decidedAt' | 'consentId'>>;

export interface UserKeyRow {
  did: string;
  kid: string;
  serviceDid: string;
  serviceUserRef: string;
  createdAt: Date;
  /** When the private half was destroyed; the DID string stays. */
  shreddedAt: Date | null;
}

export type NewUserKey = Omit<UserKeyRow, 'createdAt' | 'shreddedAt'>;

function driverKind(prisma?: PrismaClient, sqlite?: SqliteStore): StorageDriverKind {
  if (prisma) return 'postgres';
  if (sqlite) return 'sqlite';
  return 'memory';
}

export class ConsentRepository {
  private readonly driver: ConsentStorageDriver;

  constructor(prisma?: PrismaClient, sqlite?: SqliteStore) {
    this.driver = createConsentStorageDriver(driverKind(prisma, sqlite), { prisma, sqlite });
  }

  createRequest(row: NewConsentRequest): Promise<ConsentRequestRow> {
    return this.driver.createRequest(row);
  }

  findRequest(id: string): Promise<ConsentRequestRow | null> {
    return this.driver.findRequest(id);
  }

  /** Compare-and-set: applies `patch` only while the request is still `from`; null when it moved first. */
  transitionRequest(id: string, from: ConsentRequestStatus, patch: ConsentRequestPatch): Promise<ConsentRequestRow | null> {
    return this.driver.transitionRequest(id, from, patch);
  }

  /** The newest request `serviceDid` made for `agentDid` under the challenge whose start reference hashes to `challengeRefHash`. */
  findRequestByChallenge(serviceDid: string, agentDid: string, challengeRefHash: string): Promise<ConsentRequestRow | null> {
    return this.driver.findRequestByChallenge(serviceDid, agentDid, challengeRefHash);
  }

  /** Files the agent's label on request `id` once: false when it already carries one (it is never changed). */
  fileAgentLabel(id: string, agentLabelHash: string): Promise<boolean> {
    return this.driver.fileAgentLabel(id, agentLabelHash);
  }

  /** The approved requests `serviceDid` made for `agentDid` that the agent filed under `agentLabelHash`, newest first. */
  listLabelledRequests(serviceDid: string, agentDid: string, agentLabelHash: string): Promise<ConsentRequestRow[]> {
    return this.driver.listLabelledRequests(serviceDid, agentDid, agentLabelHash);
  }

  /** Whether any consent request ever named `agentDid` (its card then leaves `responsibleParty` out). */
  hasRequestForAgent(agentDid: string): Promise<boolean> {
    return this.driver.hasRequestForAgent(agentDid);
  }

  /** Marks `expired` every request still `pending` whose `expiresAt` is at or before `now`; the number marked. */
  expireRequests(now: Date): Promise<number> {
    return this.driver.expireRequests(now);
  }

  createUserKey(row: NewUserKey): Promise<UserKeyRow> {
    return this.driver.createUserKey(row);
  }

  findUserKey(did: string): Promise<UserKeyRow | null> {
    return this.driver.findUserKey(did);
  }

  /** The unshredded key of (service, service user), newest first; null when the cycle has none. */
  findLiveUserKey(serviceDid: string, serviceUserRef: string): Promise<UserKeyRow | null> {
    return this.driver.findLiveUserKey(serviceDid, serviceUserRef);
  }

  /** Every key whose private half still exists, oldest first. */
  listLiveUserKeys(): Promise<UserKeyRow[]> {
    return this.driver.listLiveUserKeys();
  }

  /** Marks the key shredded; false when it already was. */
  markUserKeyShredded(did: string, at: Date): Promise<boolean> {
    return this.driver.markUserKeyShredded(did, at);
  }
}
