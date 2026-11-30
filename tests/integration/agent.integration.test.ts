import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import agentRoutes from '../../src/routes/agent/index.js';
import { EnvSigner, derivePublicKey, publicKeyToMultibase } from '../../src/core/index.js';
import { AgentRepository } from '../../src/repositories/agent.repository.js';
import { DidKeyRepository } from '../../src/repositories/did-key.repository.js';
import { VcRepository } from '../../src/repositories/vc.repository.js';
import { AgentService } from '../../src/services/agent/agent.service.js';
import { CredentialService } from '../../src/services/credentials/credential.service.js';
import { AesGcmKeyCustody } from '../../src/services/key-custody/key-custody.js';
import { MockDIDService } from '../mocks/MockDIDService.js';
import { MockVCService } from '../mocks/MockVCService.js';
import { TestAuditTrail } from '../utils/TestAuditTrail.js';

const TEST_ADMIN_KEY = 'test-admin-key';
const ISSUER_KEY = 'a'.repeat(64);
const ISSUER_DID = `did:key:${publicKeyToMultibase(derivePublicKey(ISSUER_KEY))}`;

function makeApp() {
  const app = Fastify();
  const didService = new MockDIDService({
    id: 'did:hedera:testnet:user-1',
    verificationMethod: [
      {
        id: 'did:hedera:testnet:user-1#key-1',
        type: 'Ed25519VerificationKey2020',
        publicKeyHex: 'a'.repeat(64)
      }
    ]
  });
  const vcService = new MockVCService();
  const keyRepository = new DidKeyRepository();
  const keyCustody = new AesGcmKeyCustody('11'.repeat(32));
  const audit = new TestAuditTrail();
  let nextIndex = 0;
  const credentialService = new CredentialService(
    new VcRepository(),
    {
      claimStatusListEntry: async () => ({ statusListCredentialUrl: 'http://localhost:3000/v1/status-list/helix-status-list-1', statusListIndex: (nextIndex += 1) }),
      revokeVC: async (vcId) => ({ vcId, revoked: true, revokedAt: new Date().toISOString() }),
    },
    didService,
    new EnvSigner({ did: ISSUER_DID, envVar: 'TEST_ISSUER_KEY', env: { TEST_ISSUER_KEY: ISSUER_KEY } }),
    keyRepository,
    keyCustody,
    audit,
  );
  const service = new AgentService(
    new AgentRepository(),
    didService,
    vcService,
    audit,
    keyRepository,
    keyCustody,
    credentialService,
  );
  app.register(agentRoutes, { prefix: '/v1', agentService: service, credentialService, adminApiKey: TEST_ADMIN_KEY });
  return app;
}

describe('agent integration', () => {
  it('completes onboarding in one call, with no key material returned', async () => {
    const app = makeApp();
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/v1/enrollment-tokens',
      payload: {
        agentName: 'My Agent',
        requestedScopes: ['read:orders'],
        requestedDomains: ['https://myagent.example.com']
      }
    });
    expect(tokenRes.statusCode).toBe(201);
    const tokenBody = tokenRes.json();

    const onboard = await app.inject({
      method: 'POST',
      url: '/v1/onboard',
      payload: {
        enrollmentToken: tokenBody.token,
        domains: ['https://myagent.example.com']
      }
    });
    expect(onboard.statusCode).toBe(201);
    const onboardBody = onboard.json();
    expect(onboardBody.agentDid).toContain('did:hedera:testnet:');
    expect(onboardBody.vcId).toBeTruthy();
    // No key material — not a publicKeyHex/privateKeyHex, wallet path, or anything else.
    expect(Object.keys(onboardBody).sort()).toEqual(['agentDid', 'vcId']);
  });

  it('returns used-token error on second onboard call', async () => {
    const app = makeApp();
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/v1/enrollment-tokens',
      payload: { agentName: 'My Agent', requestedScopes: ['read:orders'] }
    });
    const token = tokenRes.json().token as string;
    await app.inject({
      method: 'POST',
      url: '/v1/onboard',
      payload: { enrollmentToken: token, domains: [] }
    });
    const second = await app.inject({
      method: 'POST',
      url: '/v1/onboard',
      payload: { enrollmentToken: token, domains: [] }
    });
    expect(second.statusCode).toBe(409);
    expect(second.json().error.code).toBe('ENROLLMENT_TOKEN_ALREADY_USED');
  });

  it("writes the token's maxDelegationDepth into every base visa the redeemed agent gets", async () => {
    const app = makeApp();
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/v1/enrollment-tokens',
      payload: { agentName: 'Deep Agent', requestedScopes: ['read:orders', 'write:orders'], maxDelegationDepth: 2 }
    });
    expect(tokenRes.statusCode).toBe(201);

    const onboard = await app.inject({
      method: 'POST',
      url: '/v1/agents',
      payload: { enrollmentToken: tokenRes.json().token }
    });
    expect(onboard.statusCode).toBe(201);
    const attestations = onboard.json().attestations as Array<{ credentialSubject: { maxDelegationDepth?: number } }>;
    expect(attestations).toHaveLength(2);
    for (const attestation of attestations) expect(attestation.credentialSubject.maxDelegationDepth).toBe(2);
  });

  it('gives the agent depth 0 when the token request leaves maxDelegationDepth out', async () => {
    const app = makeApp();
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/v1/enrollment-tokens',
      payload: { agentName: 'Flat Agent', requestedScopes: ['read:orders'] }
    });
    const onboard = await app.inject({ method: 'POST', url: '/v1/agents', payload: { enrollmentToken: tokenRes.json().token } });
    expect(onboard.json().attestations[0].credentialSubject.maxDelegationDepth).toBe(0);
  });

  it.each([6, -1, 1.5, '1'])('refuses maxDelegationDepth=%j with the POST /v1/agents error', async (maxDelegationDepth) => {
    const app = makeApp();
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/v1/enrollment-tokens',
      payload: { agentName: 'Bad Agent', requestedScopes: ['read:orders'], maxDelegationDepth }
    });
    expect(tokenRes.statusCode).toBe(400);
    expect(tokenRes.json().error).toMatchObject({
      code: 'VALIDATION_ERROR',
      message: 'maxDelegationDepth must be a whole number from 0 to 5'
    });
  });
});
