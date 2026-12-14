---
'@helixid/core': minor
---

The agent's own id for the person it acts for is now `appUserId` in the signed consent lookups
(`POST /v1/consent/challenges` and `POST /v1/consent/grants`). `forUser`, its older name, is still read as a
deprecated alias; a request that gives both with different values is refused (`CONSENT_REQUEST_INVALID`, 400).
Nothing stored changes: Helix keeps only a salted hash of the value, so grants filed under `forUser` are read back
under `appUserId` and the other way round. `serviceUserId` is unchanged.

The default `HOSTED_CONSOLE_BASE_URL` is now `https://app.helixid.dev` (was `https://hosted.helixid.io`).
