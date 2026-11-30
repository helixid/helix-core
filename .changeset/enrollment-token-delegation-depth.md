---
'@helixid/core': minor
---

`POST /v1/enrollment-tokens` takes `maxDelegationDepth` (a whole number from 0
to 5, default 0), as `POST /v1/agents` does. The depth is kept with the token,
and every base visa the agent gets when the token is redeemed carries it. A bad
value is refused with the same `400 VALIDATION_ERROR` ("maxDelegationDepth must
be a whole number from 0 to 5"). `readMaxDelegationDepth` and
`MAX_DELEGATION_DEPTH_LIMIT` now live in the agent service, which both routes
share; `MAX_DELEGATION_DEPTH_LIMIT` is still exported from the custody service.
