---
'@helixid/core': major
---

The agent's account issues its identity credential, a Helix-held key is the
default, and the recorder answers a check.

- **Identity credential.** `CredentialService.issueIdentity` takes `issuerDid`:
  the agent's controller signs the credential and its revocation entry sits on
  that DID's own status list. The custody service passes the controller: the
  account DID where accounts control agents (`accountControlsAgents`), else
  the Helix issuer (`HELIX_ISSUER_DID`).
- **Capability attestations.** `issueAttestations` signs with the agent's
  controller too (`issuerDid`, default the issuer of the agent's identity
  credential), so Helix's own key signs no credential of an account's agent.
  It keeps signing its own notices, the revocation signals.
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
