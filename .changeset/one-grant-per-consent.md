---
'@helixid/core': major
---

A consent is one grant, valid as long as the user chose; links say who they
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
