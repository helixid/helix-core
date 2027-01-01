# @helixid/core

## 6.1.1

### Patch Changes

- 2aacbe4: `POST /v1/verify` reads DID documents, Entity Cards and status lists through `getOutboundFetch()` (SafeFetch), as every
  other resolver does: public addresses only, same-origin redirects only, at most 1 MiB and 5 s a read. Its answer no
  longer says why a document could not be read; the cause is logged at debug level. A deployment that passes its own
  `fetch` to `verifyRoutes` must apply these rules itself. SafeFetch also refuses IPv4-compatible IPv6 addresses
  (`::127.0.0.1`).

## 6.1.0

### Minor Changes

- d4a68eb: The agent's own id for the person it acts for is now `appUserId` in the signed consent lookups
  (`POST /v1/consent/challenges` and `POST /v1/consent/grants`). `forUser`, its older name, is still read as a
  deprecated alias; a request that gives both with different values is refused (`CONSENT_REQUEST_INVALID`, 400).
  Nothing stored changes: Helix keeps only a salted hash of the value, so grants filed under `forUser` are read back
  under `appUserId` and the other way round. `serviceUserId` is unchanged.

  The default `HOSTED_CONSOLE_BASE_URL` is now `https://app.helixid.dev` (was `https://hosted.helixid.io`).

## 6.0.1

### Patch Changes

- 394e140: The consent page is restyled to match the console: teal on navy in light and dark, the Helix mark, each scope as a
  switch, and each duration as a card that shows when it ends. The outcome and "start at the service" screens share
  the same card. Times read as "1 Dec 2026, 12:09 UTC". Field names, values, test ids and the page's content security
  policy are unchanged; there is still no script.

## 6.0.0

### Major Changes

- 586d0d6: The consent page opens only from the service. `GET /consent/:id` needs a consent pass (`?pass=`, a
  `helix-consent-pass+jwt` the request's service signs after logging its user in: `consentRequestId`,
  `serviceUserId`, `exp` at most 120 s after `iat`, `jti` used once). The pass starts the page session and the
  route redirects to the page without it; a reload with the session cookie shows the page again. Without a pass
  or a session the page says to start at the service. `ConsentService.openPage(id, { pass, cookieToken })` now
  answers a `ConsentPageOpening`. New: `CONSENT_PASS_TYP`, `CONSENT_PASS_MAX_SECONDS`, error code
  `CONSENT_PASS_INVALID`. Helix still runs no end-user login.

  The agent finds the request made for its challenge: a consent request may carry the challenge's start
  reference (`challengeRef`; Helix keeps its SHA-256 in the new `consent_requests.challengeRefHash` column, with a
  migration), and `POST /v1/consent/challenges` answers the agent's signed lookup with that request's state
  (pending, approved with the grant, denied, expired). With `reuseLiveGrant: true` a request is answered at once
  with a live grant this user already gave this agent that covers it (audited as `consent.approved`, action
  `reused-grant`). Every service's DID document now names its Helix (`#helix`, type `HelixIdService`;
  `CustodyServiceOptions.helixApiUrl`).

### Patch Changes

- 9b15f0d: Status lists encode the same on every platform: the gzip header's OS byte is set to 255 ("unknown") instead of
  the machine's (3 on Linux, 19 on macOS), so a list and its signature no longer depend on where it was made. The
  generated fixtures are regenerated. Decoding is unchanged; lists encoded before still read.

## 5.0.0

### Major Changes

- 3b47b3e: Agents have no identity credential any more; the agent's account signs its
  capability attestations, each carrying the agent's delegation depth limit; a
  Helix-held key is the default, and the recorder answers a check.

  - **No identity credential.** No path issues an `AgentIdentityCredential`
    (custody creation and activation, token onboarding, key revocation). An
    agent is its DID, its capability attestations and the grants given to it.
    Its name is on its card only; its controller is the DID document's
    top-level `controller`. Removed: `CredentialService.issueIdentity`,
    `renewIdentity`, `reissueIdentity`, `isRevoked`, `rootIssuersOfHopsTo`,
    the `IssueIdentityInput`, `RenewIdentityInput` and `RenewedIdentity` types,
    `CustodyCredentials.issueIdentity`, `reissueIdentity` and `isRevoked`,
    `VCService.latestBySubjectDid`, `actsOnUserConsent` (and
    `ActsOnUserConsentDeps`), `CredentialCardOptions`, and the
    `credentialService` option of the VC routes (`POST /v1/vcs/:id/renew`
    renews user credentials only). The identity credential's schema, builder
    and verifier stay in `core/credentials` for the pinned KYA-OS fixtures.
  - **Capability attestations.** `issueAttestations` signs with the agent's
    controller (`issuerDid`, default the `controller` the agent's DID document
    names; the Helix issuer when it names none, or names the agent itself), so
    Helix's own key signs no credential of an account's agent. It keeps
    signing its own notices, the revocation signals. Every attestation carries
    `credentialSubject.maxDelegationDepth` (0 to 5): the `maxDelegationDepth`
    given, else the agent's custody record's, else 0. `buildCapabilityAttestation`
    takes `maxDelegationDepth` and the schema allows it; `verifyCapabilityAttestation`
    returns it. `registerAttestation` refuses an owner-signed attestation whose
    limit differs from the one the agent's custody record holds. Helix's own
    check when it adds a link under another (`maxDelegationDepthOf`) stays.
  - **Revoking an agent.** `POST /v1/agents/:did/revoke` (custody routes,
    action `revokeAgent`) and `CustodyService.revokeAgent`: every active
    capability attestation of the agent and every link it issued, with every
    link below them (`CredentialService.revokeAgent`), then its DID is
    deactivated (`CustodyDidRecords.deactivateDid`), so Helix stops serving a
    Helix-hosted agent's DID document and card (410), refuses links to it and
    signs nothing more for it. Audited as `agent_revoked`. Revoking a single
    credential (`revokeVC`) no longer cascades.
  - **Card.** `credentialCardDetails(store)` takes no options and returns the
    agent's capabilities only: no `responsibleParty` and no agent-level
    `revocation` from an identity credential. `ActiveCredentialStore` loses
    `latestBySubjectDid`.
  - **Lookups.** `listAgentCredentials` returns `{ agentDid, attestations,
hops }` (no `identity`). `getAgentScopes` needs no identity credential: an
    agent's scopes are its active attestations, none once it is revoked.
    `consentAgentName` takes a name source (`cardDetails(did)`, e.g. the custody
    service) instead of the VC service. A link to an agent is refused when its
    DID is deactivated (`DID_DEACTIVATED`), no longer with
    `AGENT_ACTIVE_CREDENTIAL_NOT_FOUND`. A key revocation reissues nothing.
    Custodial signing is refused for a deactivated DID only (refusal code
    `identity_revoked` is gone).
  - **Onboarding answers.** `POST /v1/agents` with an enrollment token answers
    `{ agentDid, attestations }`; `POST /v1/onboard` answers `{ agentDid, vcId }`
    where `vcId` is the first attestation's id (absent with no scopes); the
    `ownerDid` input is no longer read. A custody record's `credentialVcId`
    (and `vcId` on an onboarding result) is the agent's first attestation, null
    for an agent created with no scopes.
  - **DID documents.** Every agent's DID document now names a top-level
    `controller` (it was absent without accounts): the account DID, else the
    Helix issuer.
  - **Status-list binding removed.** `helixStatusListIssuers` is gone and
    `/v1/verify` is wired without it: the verifier accepts the list signed by
    the controller of the agent's DID document. `verifyEntityCard` takes
    `resolveDid` and applies the same rule (`cardListKeepers`). Needs
    `@helixid/sdk-js` 2.x.
  - **Custody default.** `BUILT_IN_CUSTODY_DEFAULTS` is now a Helix-held key on
    Helix hosting (it was the owner's own key). `SELF_CUSTODY_DEFAULTS` is the
    old value, for a build that holds no keys.
  - **Audit check.** `POST /v1/audit/check` `{ producer }` answers whether the
    caller could submit audit for that producer, with the submission's own
    authorization and nothing recorded. An MCP gate asks it at startup.
  - Stale "agent self-custody has been retired" and "the only Signer for now"
    comments are corrected.

- 70c22a2: A consent is one grant, valid as long as the user chose; links say who they
  act for.

  - **The user chooses how long.** The consent page offers "Just this once
    (5 minutes)", 1 hour, 1 day, 7 days, 30 days (each while it ends before the
    service's own `validUntil`) and the service's `validUntil` itself. Nothing
    is ticked for the user; Allow without a choice is refused
    (`CONSENT_DURATION_INVALID`). `consentDurationChoices` and
    `chosenValidUntil` are exported.
  - **One grant, never renewed.** `ConsentService.approve` signs one grant with
    the user's key, valid exactly that long. Removed: `renewHop`,
    `POST /v1/consent/renewals`, `CONSENT_RENEWAL_TYP`, `RenewedHop`, the
    `hopLifetimeSeconds` claim (no longer read), `CONSENT_WINDOW_ENDED`,
    `CONSENT_STEP_UP_REQUIRED`, and `windowUntil` on the request result.
  - **Nothing kept but the grant.** `consentId` is the grant's id. The
    `user_consents` table is no longer written or read (it stays until a later
    migration drops it); `ConsentRepository` loses `createConsent`,
    `findConsent`, `updateConsent`, `listConsents` and gains
    `deleteRequestsExpiredBefore`. A request row is deleted one request
    lifetime after it expires. `ConsentService.openConsentsForAgent` is removed.
  - **The agent reads its grants back.** New `POST /v1/consent/grants`
    (`ConsentService.findGrants`, typ `helix-consent-lookup+jwt`, signed by the
    agent): the live grants a user gave it at a service, named by `serviceDid`
    and `serviceUserId`, or by the `requestId` of a consent request a service
    just made. `CredentialService.grantsIssuedBy` lists a user's grants.
  - **Withdrawal revokes that grant** (and every link under it), under the
    user's key; its `delegation.revoked` event carries the reason
    `consent_withdrawn`. `WithdrawnConsent` is `{consentId, userDid, revoked}`.
    `RevocationService.revoke` takes an optional reason.
  - **User keys.** `UserKeyService` needs `grantsOf` (`userKeyGrantsFrom(
credentialService)`): a key is shredded once every grant it signed has
    reached its `validUntil`.
  - **Audit.** `consent.requested`, `consent.approved` and `consent.denied` all
    carry the request id as `consentRef`; the approval names the grant in
    `authorization.delegationRef`.
  - **Links say who they act for.** `buildDelegationHop` takes `onBehalfOf` and
    `issuerType` (`user` or `agent`), the link schema knows both, and every
    link Helix signs carries them: a consent grant is `user`, a link under
    another is `agent`, and a reissue keeps what the link said.

  After Harish's answers of 29 Nov:

  - **Nothing is deleted.** A consent request row stays for good; its status
    is `pending`, `approved`, `denied` or `expired` (`expireRequests` marks the
    ones nobody answered). `deleteRequestsExpiredBefore` is gone again. The
    `user_consents` table stays, and nothing new is written to it.
  - **The user can untick scopes.** The consent page shows each scope asked
    for as a ticked box; the grant is signed for what was left ticked
    (`chosenScopes`; none ticked is `CONSENT_SCOPES_INVALID`). The page names
    the agent by its registered name (`agentNameOf`, `consentAgentName`).
  - **Who may withdraw.** The service, the agent the grant was given to (a
    signed withdrawal on the user's word), and a host on behalf of the account
    that owns that agent (`agentOfConsent`, `withdrawConsentById`).
  - **Listing.** `POST /v1/consent/grants` also answers a service (the grants
    its user gave at it, to any agent or one) and an agent naming no user
    (every live grant given to it). `CredentialService.grantsGivenTo`.
  - **Audit.** A decline names the agent (actor), the service (resource) and
    the scopes (`authorization.scopeId`). A withdrawal is the grant's
    `delegation.revoked` event with reason `consent_withdrawn`, the service as
    `responsibleParty` and the grant and its scopes in `authorization`
    (`RevocationNote`). The event list is unchanged.
  - **Status entries.** `POST /v1/status-list/entries` takes `{request}`, a
    JWS the issuer signs (`STATUS_ENTRY_REQUEST_TYP`), for an agent of this
    deployment to claim an entry on its own list.
  - **Helix creates no first link.** `POST /v1/grants` and
    `CredentialService.issueRootHop` are removed (`IssueRootHopInput` becomes
    `IssueUserRootHopInput`, used by `issueUserRootHop`). A chain starts at
    consent, or with a hand-off an agent signs itself, whose copy Helix keeps
    (`POST /v1/status-list/links`, `CredentialService.registerLink`). Adding a
    link under a stored one, reading a chain and revoking a link with
    everything below it stay. `CredentialService.linksIssuedBy` lists the links
    a DID signed.

### Minor Changes

- 449de45: `POST /v1/enrollment-tokens` takes `maxDelegationDepth` (a whole number from 0
  to 5, default 0), as `POST /v1/agents` does. The depth is kept with the token,
  and every base visa the agent gets when the token is redeemed carries it. A bad
  value is refused with the same `400 VALIDATION_ERROR` ("maxDelegationDepth must
  be a whole number from 0 to 5"). `readMaxDelegationDepth` and
  `MAX_DELEGATION_DEPTH_LIMIT` now live in the agent service, which both routes
  share; `MAX_DELEGATION_DEPTH_LIMIT` is still exported from the custody service.

## 4.1.0

### Minor Changes

- 40af1dd: Own-hosted agents get their credentials at enrollment. The identity credential and the capability attestations are issued when the agent's key is registered (`helix init`, or creation of a custodial own-hosted agent), not at activation, so the `card.json` returned then is final: the owner publishes it once and never republishes after activation. Activation, by the background re-check or `POST /v1/agents/:did/activate`, reuses those credentials. If issuing fails at enrollment, enrollment still succeeds and activation issues them as before.

## 4.0.0

### Major Changes

- 77c26f1: KYA-OS conformance. Breaking: VP issuance and verification are removed; agents prove each call with a KYA-OS request proof, and `POST /v1/verify` runs the KYA-OS verifier. The service delegation-grant and agent-scopes routes are removed; the root delegation is signed by the user's did:key at consent (L3-H).

  Added: client-generated agent keys and did:web documents (`did:web:<domain>[:<kind>]:<hex>`), identity VC and per-scope attestations, Entity Cards, custody preference (self-custody or custodial, `KeyStore`) with custody audit facts, typed audit events with a recorder and journal, status lists with cascading revocation and signed revocation signals, key rotation and revocation (`reissueHop`), forward delegation with `maxDelegationDepth`, the Helix agent registry ("Make discoverable"), the account DID as each agent DID's `controller`, and Helix refusing to sign for a revoked agent (403 `AGENT_REVOKED`).

## 3.0.0

### Major Changes

- 1acfcaf: VC creation revamp.

  Breaking:

  - The prepare/finalize flow is gone: `PreparedPayloadService`, `IPreparedPayloadService`, `PreparedPayloadRepository` and `preparedPayloadRoutes` are no longer exported. Grants are issued through `ServiceProviderService` (`serviceProviderRoutes`), which signs server-side.
  - `VPRepository`, `AgentKeyRepository` (`AgentKeyRecord`, `CreateAgentKeyRecordParams`) and `ServiceRegistryRepository` (`ServiceRegistryRecord`) are replaced by `DidKeyRepository`, `AgentRecordRepository` and `ServiceRepository`, with their record types exported alongside.

  Added:

  - `expireAt` is optional when onboarding an agent: without it the agent's credential stays valid until it is revoked.
  - Service delegation grants can cover several agents at once, and `IssueDelegationGrantInput` / `DelegateAuthorityOptions` are exported.
  - `ServiceProviderService.enrollService` / `generateServiceId` for registering services, and `DIDRouteAction` / `DIDRouteOptions` types for the DID routes.
  - Audit events name the service on `VP_VERIFIED` and the claimed agent on `VP_REJECTED`.

### Minor Changes

- 97d8f2f: Consent grants are bound to their service and to the agent's own scopes.

  - `verifyVP`: a grant must be issued by the VP's `targetService` (`CONSENT_GRANT_WRONG_SERVICE`); a grant to a delegating agent with `allowDelegation: false` does not cover its delegates (`CONSENT_GRANT_NOT_DELEGABLE`); a grant to an ancestor is intersected only with the credentials delegated from that ancestor, so a delegate's own onboarding credential no longer widens it.
  - Grant issuance refuses scopes outside the agent's own (non-delegated) credential scopes (`CONSENT_GRANT_SCOPE_NOT_ALLOWED`) and grants of only `accept-terms` (`CONSENT_NO_GRANTABLE_SCOPES`), and accepts `allowDelegation`.
  - New `GET /v1/service-delegation-grants/agent-scopes?serviceDid=&agentDid=` (authorized as `agentScopes`).
  - `signVP` no longer inherits a delegator's grant that has `allowDelegation: false`.

## 2.0.1

### Patch Changes

- 2c98211: Bump dependencies to latest in-range (semver-compatible) versions.

## 2.0.0

### Major Changes

- dc59cf2: Release the changes accumulated on `main` since the last npm publish (1.0.0) that were never pushed to npm:

  - Retire agent self-custody: server-side keygen, DB-held keys, no wallet file — this removes the self-custody API surface, hence the major bump
  - Add custodial agent-to-agent delegation
  - Add `ACCOUNT_AUTH_REQUIRED` / `ACCOUNT_FORBIDDEN` error codes
  - Hold SP-issued consent credentials on the platform
