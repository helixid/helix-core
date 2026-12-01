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
