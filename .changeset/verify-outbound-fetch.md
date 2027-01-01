---
'@helixid/core': patch
---

`POST /v1/verify` reads DID documents, Entity Cards and status lists through `getOutboundFetch()` (SafeFetch), as every
other resolver does: public addresses only, same-origin redirects only, at most 1 MiB and 5 s a read. Its answer no
longer says why a document could not be read; the cause is logged at debug level. A deployment that passes its own
`fetch` to `verifyRoutes` must apply these rules itself. SafeFetch also refuses IPv4-compatible IPv6 addresses
(`::127.0.0.1`).
