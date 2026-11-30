import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import supertest from 'supertest';
import { HelixClient } from '@helixid/sdk-js';
import {
  LIVE_HEDERA_TIMEOUT_MS,
  onboardLiveAgent,
  resetLiveTestDatabase,
  startLiveApi,
  type LiveApi,
} from '../utils/liveApi.js';

// An agent has no identity credential (Harish, 2026-11-30), so nothing of an
// agent's renews through HelixClient.renewVC(): its capability attestations
// are re-issued by their issuer. Only user credentials renew there.
describe('VC Renewal Live Integration', () => {
  let api: LiveApi;

  beforeAll(async () => {
    await resetLiveTestDatabase();
    api = await startLiveApi();
  });

  afterAll(async () => {
    await api?.stop();
  });

  it("refuses to renew an agent's capability attestation, and leaves it as it was", async () => {
    const client = new HelixClient(api.baseUrl, { adminApiKey: api.adminApiKey });
    const http = supertest(api.baseUrl);
    const agent = await onboardLiveAgent(api, {
      agentName: 'Live Renewal Agent',
      requestedScopes: ['read:orders', 'write:orders'],
      requestedDomains: ['https://live-renewal.agent.example.com'],
    });

    await expect(client.renewVC(agent.vcId, {})).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    const details = await client.getVC(agent.vcId);
    expect(details.status).toBe('active');
    expect(details.renewedByVcId ?? null).toBeNull();
    const credentialsRes = await http
      .get(`/v1/agents/${encodeURIComponent(agent.did)}/credentials`)
      .set('x-admin-api-key', api.adminApiKey);
    expect(credentialsRes.statusCode).toBe(200);
    expect(credentialsRes.body).not.toHaveProperty('identity');
    const attested = (credentialsRes.body.attestations as Array<{ credential: { credentialSubject: { capability: string } } }>)
      .map((entry) => entry.credential.credentialSubject.capability)
      .sort();
    expect(attested).toEqual(['read:orders', 'write:orders']);
  }, LIVE_HEDERA_TIMEOUT_MS);

  it('rejects renewing an already-revoked credential', async () => {
    const client = new HelixClient(api.baseUrl, { adminApiKey: api.adminApiKey });
    const http = supertest(api.baseUrl);
    const agent = await onboardLiveAgent(api, {
      agentName: 'Live Renewal Revoked Agent',
      requestedScopes: ['read:orders'],
      requestedDomains: ['https://live-renewal-revoked.agent.example.com'],
    });

    await http
      .post(`/v1/vcs/${agent.vcId}/revoke`)
      .set('x-admin-api-key', api.adminApiKey)
      .send({});

    await expect(client.renewVC(agent.vcId, {})).rejects.toMatchObject({
      code: 'VC_ALREADY_REVOKED',
    });
  }, LIVE_HEDERA_TIMEOUT_MS);
});
