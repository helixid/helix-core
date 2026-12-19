---
'@helixid/core': minor
---

An OAuth 2.1 authorization server for MCP clients, so a client that speaks the MCP authorization spec can call a
provider's MCP server without holding a KYA-OS key. `oauthAuthorizationServerRoutes` serves
`/.well-known/oauth-authorization-server`, `/oauth/jwks.json`, dynamic client registration (`/oauth/register`,
RFC 7591), `/oauth/authorize` (authorization code with PKCE S256 and a required `resource`), `/oauth/token`,
`/oauth/revoke` and `/oauth/introspect`, plus admin-key management of a service's MCP server registrations
(`/v1/oauth/resources`) and of its client-agent bindings (`/v1/oauth/bindings/:id`). A host can pass `authorize` and
`authorizeIntrospection` hooks; without an introspection hook every introspection caller is refused.

At `/oauth/authorize` the browser goes to the provider's login page, which returns a login assertion signed by the
service's DID (`signOAuthLoginAssertion`, typ `helix-oauth-login+jwt`). The user then allows the client on the Helix
consent page, which now names the client as an unverified app and shows its redirect host. Each client gets one
Helix-held agent per user and service. Every access token stands on a root grant signed by the user's pairwise
did:key. Access tokens are RFC 9068 JWTs (`typ: at+jwt`, one audience: the resource) signed with
`HELIX_OAUTH_SIGNING_KEY`. Refresh tokens rotate, and reusing one revokes its family. A refresh is refused once the
grant is withdrawn or expires, or once the agent is revoked.

New exports: `OAuthService`, `OAuthRepository`, the custody, credential and consent adapters (`oauthAgentPort`,
`oauthGrantPort`, `oauthConsentPort`), `createOAuthSigningKey`, the validation helpers, `ConsentService.createHostedRequest`
and `startHostedPage`, `CredentialService.storedCredential`, and `CustodyService.isLiveAgent`. `isLiveAgent` is also
false for an agent whose DID was deactivated by `revokeAgent`, unlike `isActiveAgent`.

Storage: six new tables (migration `20261216120000_oauth_authorization_server`, adds only). SQLite creates them in code.

Config: `HELIX_OAUTH_SIGNING_KEY` is required in production when the plugin is registered, and it must differ from
`HELIX_SIGNING_KEY` and `AUDIT_RECORDER_SIGNING_KEY`. Outside production a per-process key is used. Optional:
`HELIX_OAUTH_SIGNER_DID`, `HELIX_OAUTH_SIGNING_KID`, `HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS`,
`HELIX_OAUTH_ACCESS_TOKEN_TTL_SECONDS` (600), `HELIX_OAUTH_REFRESH_TOKEN_TTL_DAYS` (30),
`HELIX_OAUTH_AUTHORIZATION_TTL_SECONDS` (600), `HELIX_OAUTH_CODE_TTL_SECONDS` (60), `HELIX_OAUTH_CLIENT_IDLE_DAYS` (90),
`HELIX_OAUTH_SWEEP_INTERVAL_SECONDS` (300, 0 off) and `HELIX_OAUTH_DCR_ENABLED` (true).

The reference server (`src/server.ts`) registers the plugin, so starting it with `NODE_ENV=production` now also
requires `HELIX_OAUTH_SIGNING_KEY`. `openapi.yaml` lists the new endpoints.
