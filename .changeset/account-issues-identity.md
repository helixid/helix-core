---
'@helixid/core': major
---

Agents have no identity credential any more; the agent's account signs its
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
