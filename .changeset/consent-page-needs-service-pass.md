---
'@helixid/core': major
---

The consent page opens only from the service. `GET /consent/:id` needs a consent pass (`?pass=`, a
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
