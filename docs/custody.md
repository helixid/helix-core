# Key custody and DID hosting

KYA-OS story F-3. Every agent, service and owner on Helix makes two choices, independently, in any combination.

| Choice | `self` / `own` | `helix` |
| --- | --- | --- |
| Key custody (`keyCustody`) | The private key is generated and kept on your side. The SDK signs through its Signer. Helix only ever sees the public key. | Helix generates the key, keeps it in its key store, and signs for you when you ask. |
| DID hosting (`didHosting`) | Your did:web lives on your own domain. You publish `did.json` and `card.json` there. | Your did:web lives under the Helix domain. Helix serves the documents. |

## What `custody: helix` means for conformance

The KYA-OS spec (SPEC §4.5) says an implementation that holds an agent's key is not conformant for that agent. So every agent, service or owner whose key Helix holds is labelled `custody: helix`. It is left out of every Core and Card conformance claim. `GET /v1/conformance/report` lists it under `excluded`.

Verifiers still accept its proofs. A key is a key, and the label is about what Helix may claim, not about whether the proofs hold.

Self-custody (`custody: self`) is the conformant tier. Only self-custody subjects appear in the report's `claimSet`.

## Defaults

An account can set a preference, `custody.defaultKeyCustody` and `custody.defaultDidHosting`. New agents and services use it unless they choose otherwise. Existing ones keep their custody. The hosted build stores the preference per account (`GET` / `PUT /v1/account/custody`).

With no preference set, the default is a Helix-held key on Helix hosting. Holding your own key and hosting your own DID are a choice you make per agent, or once as the account preference. A build that cannot hold keys (the open-source server) states its own default: self-custody on Helix hosting.

## Who signs an agent's credentials

An agent has no identity credential: it is its DID, its capability attestations and the grants given to it. Its name is on its card only.

An agent's DID document names a top-level `controller`. On the hosted build it is the agent's account DID; on a build without accounts it is the issuer DID from the environment (`HELIX_ISSUER_DID`, key in `HELIX_SIGNING_KEY`). That DID signs the agent's capability attestations, and their revocation entries sit on that DID's own status list, which the Helix API serves. A verifier accepts that list when it is signed by the controller named in the agent's DID document, so a service needs no status-list configuration to accept Helix agents.

Each capability attestation carries the agent's delegation depth limit (`credentialSubject.maxDelegationDepth`, 0 to 5): how many links may sit below the agent in a chain. A service takes the smallest limit among the agent's attestations.

## Revoking an agent

`POST /v1/agents/:did/revoke` revokes every capability attestation the agent holds and every link it issued, with every link below them, then deactivates its DID here: Helix stops serving a Helix-hosted agent's DID document and card (both answer 410), refuses links to it and signs nothing more for it. An own-hosted agent's documents stay wherever its owner serves them.

## Onboarding

Self-custody, with an enrollment token:

1. `POST /v1/agents` with `keyCustody: "self"` returns an enrollment token.
2. `helix init --token <token> --out <dir>` generates the key on your host and registers only the public JWK, with a proof of possession. It writes `did.json`, `card.json`, `signing-key.env` (the private key, mode 0600) and `helix-agent.json` to `<dir>`.
3. With Helix hosting the agent is active at once. With your own domain, publish the two documents. Helix reads them from your domain and activates the agent only when `did.json` is the document of that DID and lists the key you registered, and `card.json` (found from the DID document) is a valid Entity Card for the same DID and key. The check runs:
   - in `helix init`, right after enrolling (skip it with `--no-activate`);
   - in the background, until the documents are live (see below);
   - when you click "Check now" on the agent in the console. The console also checks when the card comes into view or the tab regains focus;
   - when you call `POST /v1/agents/{did}/activate` (or `/v1/services/{did}/activate`), or `activateAgent()` in sdk-js and `activate_agent()` in sdk-py, which call it.

You do not have to click "Check now" or call the API: while a subject waits for its documents (`status: "pending_resolution"`), every API instance re-checks it in the background with the same check, and activates it once they are live. The activation is audited like a manual one, with the actor `system`. The first check is 2 minutes after the subject starts waiting, each next one twice as long after the last (at most an hour apart), and checks stop after 3 days; "Check now" in the console, or the API, still works after that. Each run reads at most 20 subjects and one per owner domain, and each subject is claimed before its documents are read, so several API instances never check or activate it twice. Settings: `CUSTODY_RECHECK_ENABLED` (default `true`), `CUSTODY_RECHECK_TICK_SECONDS` (60), `CUSTODY_RECHECK_INITIAL_INTERVAL_SECONDS` (120), `CUSTODY_RECHECK_MAX_INTERVAL_SECONDS` (3600), `CUSTODY_RECHECK_GIVE_UP_AFTER_SECONDS` (259200) and `CUSTODY_RECHECK_BATCH_SIZE` (20). The status is on `GET /v1/agents/{did}/custody` (and `/v1/services/{did}/custody`), and for every subject on `GET /v1/conformance/report`.

Full custody is one call: `POST /v1/agents` with `keyCustody: "helix"`. The agent signs through `HelixCustodialSigner`, which calls `POST /v1/agents/{did}/sign`. Application code is the same in both modes. Only the line that builds the Signer differs.

Services take the same choice on `POST /v1/services`. Owners, whose keys sign capability attestations, use `POST /v1/owners`.

## Changing custody

`POST /v1/agents/{did}/custody` with the other `keyCustody` is a key rotation:

- the new key is generated in the new place (with `helix custody take` on your host for a change to self);
- the DID document lists both keys during the overlap (default 24 hours), so proofs made before the change still verify;
- the key Helix held is shredded at once when you take custody yourself;
- delegation hops bound to the old key are reissued in story C-E. F-3 calls the reissue seam and reports that it is pending;
- when the overlap ends (`POST .../custody/finalize`), the old key is revoked and leaves the document.

## Where the keys are

Helix-held private keys live in `wrapped_keys`, each wrapped with AES-256-GCM under the key-encryption key `HELIX_KEY_STORE_KEK`, behind the `KeyStore` interface. No code reads a private key from a table directly. A KMS-backed key store is planned for phase 4.

For a self-custody subject, Helix stores no private key at all. Requests that carry private key material are refused.

## Audit

Every custody choice, activation, change, key revocation and shred, and every custodial signature or refused signature, is an audit event naming the actor and the agent, service or owner. A custodial signature is recorded by the digest and length of what was signed, never the bytes.
