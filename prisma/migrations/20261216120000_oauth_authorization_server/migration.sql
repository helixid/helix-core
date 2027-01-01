-- OAuth 2.1 authorization server for MCP (oauthAuthorizationServerRoutes): the MCP servers a service registered
-- (RFC 8707 resources), clients from dynamic registration (RFC 7591), authorization requests, the Helix-held agent
-- DID acting for one user of one service through one client, one-time codes, and rotating refresh tokens.
-- Additive only: new tables and indexes, nothing existing is changed. Secrets (client secrets, codes, refresh
-- tokens) are stored as SHA-256 only. "One live row" (a resource URL; a binding's client/service/user) is a
-- nullable UNIQUE column set to NULL when the row is revoked or retired (NULLs never collide).
-- CreateTable
CREATE TABLE "oauth_resources" (
    "id" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "liveResource" TEXT,
    "serviceDid" TEXT NOT NULL,
    "loginUrl" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "logoUrl" TEXT,
    "scopes" JSONB NOT NULL,
    "defaultScopes" JSONB,
    "registrationPolicy" TEXT NOT NULL,
    "allowedClientIds" JSONB,
    "grantWindowSeconds" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "oauth_resources_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_clients" (
    "clientId" TEXT NOT NULL,
    "secretHash" TEXT,
    "clientName" TEXT NOT NULL,
    "redirectUris" JSONB NOT NULL,
    "tokenEndpointAuthMethod" TEXT NOT NULL,
    "grantTypes" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastUsedAt" TIMESTAMP(3),
    "disabledAt" TIMESTAMP(3),

    CONSTRAINT "oauth_clients_pkey" PRIMARY KEY ("clientId")
);

-- CreateTable
CREATE TABLE "oauth_authorization_requests" (
    "id" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "resourceId" TEXT NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "state" TEXT,
    "codeChallenge" TEXT NOT NULL,
    "scopes" JSONB NOT NULL,
    "browserTokenHash" TEXT NOT NULL,
    "serviceUserRef" TEXT,
    "agentDid" TEXT,
    "consentRequestId" TEXT,
    "status" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "oauth_authorization_requests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_agent_bindings" (
    "id" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "serviceDid" TEXT NOT NULL,
    "serviceUserRef" TEXT NOT NULL,
    "agentDid" TEXT NOT NULL,
    "liveKey" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "retiredAt" TIMESTAMP(3),

    CONSTRAINT "oauth_agent_bindings_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_authorization_codes" (
    "codeHash" TEXT NOT NULL,
    "authorizationRequestId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "codeChallenge" TEXT NOT NULL,
    "scopes" JSONB NOT NULL,
    "agentDid" TEXT NOT NULL,
    "grantId" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "usedAt" TIMESTAMP(3),

    CONSTRAINT "oauth_authorization_codes_pkey" PRIMARY KEY ("codeHash")
);

-- CreateTable
CREATE TABLE "oauth_refresh_tokens" (
    "tokenHash" TEXT NOT NULL,
    "familyId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "agentDid" TEXT NOT NULL,
    "grantId" TEXT NOT NULL,
    "scopes" JSONB NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotatedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "revokedReason" TEXT,

    CONSTRAINT "oauth_refresh_tokens_pkey" PRIMARY KEY ("tokenHash")
);

-- CreateIndex
CREATE UNIQUE INDEX "oauth_resources_liveResource_key" ON "oauth_resources"("liveResource");

-- CreateIndex
CREATE INDEX "oauth_resources_serviceDid_idx" ON "oauth_resources"("serviceDid");

-- CreateIndex
CREATE INDEX "oauth_resources_resource_idx" ON "oauth_resources"("resource");

-- CreateIndex
CREATE INDEX "oauth_authorization_requests_status_expiresAt_idx" ON "oauth_authorization_requests"("status", "expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "oauth_agent_bindings_liveKey_key" ON "oauth_agent_bindings"("liveKey");

-- CreateIndex
CREATE INDEX "oauth_agent_bindings_clientId_serviceDid_serviceUserRef_idx" ON "oauth_agent_bindings"("clientId", "serviceDid", "serviceUserRef");

-- CreateIndex
CREATE INDEX "oauth_agent_bindings_serviceDid_idx" ON "oauth_agent_bindings"("serviceDid");

-- CreateIndex
CREATE INDEX "oauth_agent_bindings_agentDid_idx" ON "oauth_agent_bindings"("agentDid");

-- CreateIndex
CREATE INDEX "oauth_refresh_tokens_familyId_idx" ON "oauth_refresh_tokens"("familyId");

-- CreateIndex
CREATE INDEX "oauth_refresh_tokens_grantId_idx" ON "oauth_refresh_tokens"("grantId");

-- CreateIndex
CREATE INDEX "oauth_refresh_tokens_agentDid_clientId_idx" ON "oauth_refresh_tokens"("agentDid", "clientId");

