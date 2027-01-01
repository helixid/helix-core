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
 * The OAuth authorization server's ports over Helix's own services: agents
 * through custody (Helix-held key, Helix-hosted did:web, attestations by the
 * agent's controller), grants through the credential store and consent
 * withdrawals, consent requests through `ConsentService`.
 */

import { DELEGATION_CREDENTIAL_TYPE, type SignedDelegationHop } from '../../core/credentials/types.js';
import { ErrorCode } from '../../core/errors/codes.js';
import { HelixError } from '../../core/errors/HelixError.js';
import type { ConsentService } from '../consent/consent.service.js';
import type { CredentialService, StoredCredential } from '../credentials/credential.service.js';
import type { CustodyService } from '../custody/custody.service.js';
import type { OAuthAgentPort, OAuthConsentPort, OAuthGrantPort, OAuthGrantView } from './oauth.service.js';

/** The custody actor recorded for what the authorization server does. */
export const OAUTH_CUSTODY_ACTOR = 'helix-oauth';

export interface OAuthAgentAdapterOptions {
  custody: Pick<CustodyService, 'createAgent' | 'isLiveAgent' | 'revokeAgent'>;
  credentials: Pick<CredentialService, 'listAgentCredentials' | 'issueAttestations'>;
  /**
   * The DID that owns (controls) the agents created for a service: on a
   * hosted deployment, the account the service belongs to, so the provider
   * sees and can revoke them. Undefined: the deployment's issuer.
   */
  ownerOf?: ((serviceDid: string) => Promise<string | undefined>) | undefined;
  /** Told about every agent created, e.g. to link it to the owner's account (never as discoverable). */
  onAgentCreated?: ((input: { agentDid: string; serviceDid: string; clientId: string; owner: string | undefined }, requestId: string) => Promise<void>) | undefined;
}

/** Agents as custody makes them: a Helix-held key and a Helix-hosted DID, no delegation below them. */
export function oauthAgentPort(options: OAuthAgentAdapterOptions): OAuthAgentPort {
  const context = (requestId: string, owner?: string): Parameters<CustodyService['createAgent']>[1] => ({
    requestId,
    actor: OAUTH_CUSTODY_ACTOR,
    ...(owner === undefined ? {} : { owner }),
  });
  return {
    async create(input, requestId): Promise<string> {
      const owner = await options.ownerOf?.(input.serviceDid);
      const created = await options.custody.createAgent(
        { name: input.name, scopes: [...input.scopes], keyCustody: 'helix', didHosting: 'helix', maxDelegationDepth: 0 },
        context(requestId, owner),
      );
      await options.onAgentCreated?.({ agentDid: created.did, serviceDid: input.serviceDid, clientId: input.clientId, owner }, requestId);
      return created.did;
    },
    async ensureScopes(agentDid, scopes, _serviceDid, requestId): Promise<void> {
      const held = new Set(
        (await options.credentials.listAgentCredentials(agentDid)).attestations
          .filter((attestation) => attestation.status === 'active')
          .map((attestation) => attestation.credential.credentialSubject.capability),
      );
      const missing = scopes.filter((scope) => !held.has(scope));
      if (missing.length > 0) await options.credentials.issueAttestations({ agentDid, capabilities: missing }, requestId);
    },
    // Revoked agents keep an active custody record; their DID is deactivated.
    isActive: (agentDid) => options.custody.isLiveAgent(agentDid),
    async revoke(agentDid, requestId): Promise<void> {
      await options.custody.revokeAgent(agentDid, context(requestId));
    },
  };
}

/** A user's root grant (the first link, a delegation credential it issued to the agent), or undefined. */
function grantView(stored: StoredCredential<SignedDelegationHop>): OAuthGrantView | undefined {
  const hop = stored.credential;
  const subject = hop.credentialSubject;
  if (!Array.isArray(hop.type) || !hop.type.includes(DELEGATION_CREDENTIAL_TYPE)) return undefined;
  if (subject.parentCapability !== subject.invocationTarget || typeof subject.invoker !== 'string') return undefined;
  const validUntil = new Date(hop.validUntil);
  if (Number.isNaN(validUntil.getTime())) return undefined;
  return {
    id: stored.vcId,
    agentDid: subject.invoker,
    serviceDid: subject.invocationTarget,
    scopes: [...subject.allowedAction],
    validUntil,
    active: stored.status === 'active' && stored.revokedAt === null,
  };
}

export interface OAuthGrantAdapterOptions {
  credentials: Pick<CredentialService, 'storedCredential' | 'grantsGivenTo'>;
  consent: Pick<ConsentService, 'withdrawConsentById'>;
  clock?: (() => number) | undefined;
}

/** Grants as consent signs them, revoked as a withdrawal on the user's behalf (under the user's key). */
export function oauthGrantPort(options: OAuthGrantAdapterOptions): OAuthGrantPort {
  const clock = options.clock ?? Date.now;
  return {
    async find(grantId): Promise<OAuthGrantView | undefined> {
      const stored = await options.credentials.storedCredential<SignedDelegationHop>(grantId);
      return stored === undefined ? undefined : grantView(stored);
    },
    async liveGrants(agentDid, serviceDid): Promise<OAuthGrantView[]> {
      const now = clock();
      return (await options.credentials.grantsGivenTo(agentDid))
        .map(grantView)
        .filter((grant): grant is OAuthGrantView => grant !== undefined && grant.active && grant.serviceDid === serviceDid && grant.validUntil.getTime() > now);
    },
    async revoke(grantId, _reason, requestId): Promise<void> {
      try {
        await options.consent.withdrawConsentById(grantId, requestId);
      } catch (error) {
        // Not a grant a user of this deployment signed, or its user key is already gone: nothing left to revoke under it.
        if (error instanceof HelixError && (error.code === ErrorCode.CONSENT_NOT_FOUND || error.code === ErrorCode.USER_KEY_NOT_SIGNABLE)) return;
        throw error;
      }
    },
  };
}

/** Consent requests the authorization server makes, through `ConsentService`. */
export function oauthConsentPort(consent: Pick<ConsentService, 'createHostedRequest' | 'result'>): OAuthConsentPort {
  return {
    async createHostedRequest(input, requestId): ReturnType<OAuthConsentPort['createHostedRequest']> {
      const created = await consent.createHostedRequest(input, requestId);
      return { id: created.id, status: created.status, ...(created.consentId === undefined ? {} : { consentId: created.consentId }) };
    },
    async state(consentRequestId): ReturnType<OAuthConsentPort['state']> {
      const result = await consent.result(consentRequestId);
      return { status: result.status, ...(result.consentId === undefined ? {} : { consentId: result.consentId }) };
    },
  };
}
