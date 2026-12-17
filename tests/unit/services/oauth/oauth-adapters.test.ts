// Copyright 2026 DgVerse LLP
// The OAuth authorization server's ports over Helix's own services: custody for agents, the credential store and
// consent withdrawals for grants, and ConsentService for consent requests.
import { describe, expect, it, vi } from 'vitest';
import { HelixError } from '../../../../src/core/index.js';
import { OAUTH_CUSTODY_ACTOR, oauthAgentPort, oauthConsentPort, oauthGrantPort } from '../../../../src/services/oauth/oauth-adapters.js';
import { harness } from '../custody/harness.js';
import { AGENT, API, OTHER_AGENT, SERVICE, consentWorld } from '../consent/harness.js';

describe('agent port (custody)', () => {
  const attestation = (capability: string, status: 'active' | 'revoked' = 'active') => ({
    vcId: `att-${capability}`,
    status,
    revokedAt: status === 'revoked' ? '2026-01-01T00:00:00.000Z' : null,
    credential: { credentialSubject: { capability } },
  });

  it('creates a Helix-held, Helix-hosted agent owned by the service’s account, and reports it', async () => {
    const h = harness();
    const onAgentCreated = vi.fn(async () => undefined);
    const port = oauthAgentPort({
      custody: h.service,
      credentials: { listAgentCredentials: vi.fn(), issueAttestations: vi.fn() } as never,
      ownerOf: async () => 'did:web:helix.example:accounts:acme',
      onAgentCreated,
    });
    const did = await port.create({ name: 'Claude for Shop', scopes: ['orders:read'], serviceDid: SERVICE.did, clientId: 'client-1' }, 'req-1');
    expect(did).toMatch(/^did:web:helix\.example:agents:/);
    expect(await h.records.findRecord(did)).toMatchObject({ keyCustody: 'helix', didHosting: 'helix', name: 'Claude for Shop', maxDelegationDepth: 0, ownerDid: 'did:web:helix.example:accounts:acme' });
    expect(h.attested.map((entry) => entry.capability)).toEqual(['orders:read']);
    expect(await port.isActive(did)).toBe(true);
    expect(onAgentCreated).toHaveBeenCalledWith({ agentDid: did, serviceDid: SERVICE.did, clientId: 'client-1', owner: 'did:web:helix.example:accounts:acme' }, 'req-1');

    await port.revoke(did, 'req-2');
    expect(h.revokedAgents).toEqual([did]);
    expect(await port.isActive(did)).toBe(false);
    expect(await port.isActive('did:web:helix.example:agents:unknown')).toBe(false);
  });

  it('records the authorization server as the custody actor, and needs no owner', async () => {
    const h = harness();
    const createAgent = vi.spyOn(h.service, 'createAgent');
    const port = oauthAgentPort({ custody: h.service, credentials: {} as never });
    await port.create({ name: 'A', scopes: [], serviceDid: SERVICE.did, clientId: 'c' }, 'req');
    expect(createAgent.mock.calls[0]![1]).toEqual({ requestId: 'req', actor: OAUTH_CUSTODY_ACTOR });
  });

  it('issues only the attestations the agent lacks', async () => {
    const issueAttestations = vi.fn(async () => []);
    const port = oauthAgentPort({
      custody: {} as never,
      credentials: {
        listAgentCredentials: async () => ({ agentDid: 'a', attestations: [attestation('orders:read'), attestation('orders:refund', 'revoked')], hops: [] }) as never,
        issueAttestations,
      },
    });
    await port.ensureScopes('did:web:a', ['orders:read', 'orders:refund'], SERVICE.did, 'req');
    expect(issueAttestations).toHaveBeenCalledWith({ agentDid: 'did:web:a', capabilities: ['orders:refund'] }, 'req');
    issueAttestations.mockClear();
    await port.ensureScopes('did:web:a', ['orders:read'], SERVICE.did, 'req');
    expect(issueAttestations).not.toHaveBeenCalled();
  });
});

describe('grant port and consent port (ConsentService)', () => {
  it('finds a user grant, lists the live ones per service, and withdraws one under the user key', async () => {
    const world = consentWorld();
    const { approved } = await world.consentTo({ grant: world.grant({ scopes: ['orders:read', 'orders:refund'] }) });
    const port = oauthGrantPort({ credentials: world.credentials, consent: world.consent, clock: world.now });
    const found = await port.find(approved.consentId);
    expect(found).toMatchObject({ id: approved.consentId, agentDid: AGENT.did, serviceDid: SERVICE.did, scopes: ['orders:read', 'orders:refund'], active: true });
    expect(found!.validUntil.getTime()).toBe(Date.parse(approved.hop.validUntil));
    expect((await port.liveGrants(AGENT.did, SERVICE.did)).map((grant) => grant.id)).toEqual([approved.consentId]);
    expect(await port.liveGrants(AGENT.did, 'did:web:other.example')).toEqual([]);
    expect(await port.liveGrants(OTHER_AGENT.did, SERVICE.did)).toEqual([]);
    expect(await port.find('urn:uuid:unknown')).toBeUndefined();

    await port.revoke(approved.consentId, 'superseded', 'req');
    expect(await port.find(approved.consentId)).toMatchObject({ active: false });
    expect(await port.liveGrants(AGENT.did, SERVICE.did)).toEqual([]);
    // Withdrawing again, or something that is no user grant, changes nothing.
    await expect(port.revoke(approved.consentId, 'again', 'req')).resolves.toBeUndefined();
    await expect(port.revoke('urn:uuid:unknown', 'x', 'req')).resolves.toBeUndefined();
  });

  it('drops expired grants from the live ones', async () => {
    const world = consentWorld();
    await world.consentTo({}, undefined, 'window');
    const port = oauthGrantPort({ credentials: world.credentials, consent: world.consent, clock: world.now });
    expect(await port.liveGrants(AGENT.did, SERVICE.did)).toHaveLength(1);
    world.advance(2 * 86400);
    expect(await port.liveGrants(AGENT.did, SERVICE.did)).toEqual([]);
  });

  it('reads only root delegation credentials as grants', async () => {
    const port = oauthGrantPort({
      credentials: {
        storedCredential: async (id: string) =>
          ({
            vcId: id,
            status: 'active',
            revokedAt: null,
            credential:
              id === 'attestation'
                ? { type: ['VerifiableCredential', 'CapabilityAttestation'], credentialSubject: {} }
                : id === 'link'
                  ? { type: ['VerifiableCredential', 'DelegationCredential'], validUntil: '2030-01-01T00:00:00Z', credentialSubject: { invoker: 'did:a', parentCapability: 'urn:parent', invocationTarget: 'did:s', allowedAction: ['x'] } }
                  : { type: ['VerifiableCredential', 'DelegationCredential'], validUntil: 'never', credentialSubject: { invoker: 'did:a', parentCapability: 'did:s', invocationTarget: 'did:s', allowedAction: ['x'] } },
          }) as never,
        grantsGivenTo: async () => [],
      },
      consent: { withdrawConsentById: vi.fn() },
    });
    expect(await port.find('attestation')).toBeUndefined();
    expect(await port.find('link')).toBeUndefined();
    expect(await port.find('bad-date')).toBeUndefined();
  });

  it('passes other withdrawal failures on', async () => {
    const port = oauthGrantPort({
      credentials: {} as never,
      consent: {
        withdrawConsentById: async () => {
          throw new HelixError('INTERNAL_ERROR', 'boom', 500);
        },
      },
    });
    await expect(port.revoke('g', 'x', 'req')).rejects.toThrow('boom');
  });

  it('makes hosted consent requests and reads their state', async () => {
    const world = consentWorld();
    const port = oauthConsentPort(world.consent);
    const created = await port.createHostedRequest(
      {
        serviceDid: SERVICE.did,
        serviceUserId: 'user-1',
        agentDid: AGENT.did,
        scopes: ['orders:read'],
        validUntil: new Date(world.now() + 86400_000),
        display: { serviceName: 'Shop orders' },
        client: { name: 'Claude', redirectHost: '127.0.0.1:7777' },
        returnUrl: `${API}/oauth/authorize/consented?authorization=a`,
      },
      'req',
    );
    expect(created).toEqual({ id: created.id, status: 'pending' });
    expect(await port.state(created.id)).toEqual({ status: 'pending' });
    const started = await world.consent.startHostedPage(created.id);
    const opened = await world.consent.openPage(created.id, { cookieToken: started.pageToken });
    if (opened.kind !== 'page') throw new Error('expected the page');
    const approved = await world.consent.approve(created.id, { cookieToken: started.pageToken, formToken: started.pageToken, grantDigest: opened.request.grantDigest, duration: 'window' }, 'req');
    expect(await port.state(created.id)).toEqual({ status: 'approved', consentId: approved.consentId });
    const reused = await port.createHostedRequest(
      {
        serviceDid: SERVICE.did,
        serviceUserId: 'user-1',
        agentDid: AGENT.did,
        scopes: ['orders:read'],
        validUntil: new Date(world.now() + 86400_000),
        display: { serviceName: 'Shop orders' },
        client: { name: 'Claude', redirectHost: '127.0.0.1:7777' },
        returnUrl: `${API}/oauth/authorize/consented?authorization=b`,
      },
      'req',
    );
    expect(reused).toEqual({ id: reused.id, status: 'approved', consentId: approved.consentId });
  });
});
