// Copyright 2026 DgVerse LLP
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AgentService, mapAgentError } from '../../../src/services/agent/agent.service.js';
import { 
  ChallengeNotFoundError, 
  ChallengeSignatureInvalidError,
  ChallengeExpiredError,
  ChallengeAlreadyVerifiedError,
  EnrollmentTokenNotFoundError,
  EnrollmentTokenAlreadyUsedError,
  EnrollmentTokenExpiredError,
  AgentAlreadyOnboardedError,
  HelixError,
  ErrorCode
} from '../../../src/core/index.js';

vi.mock('../../../src/core/index.js', async () => {
  const actual = await vi.importActual('../../../src/core/index.js') as any;
  return {
    ...actual,
    verifySignature: vi.fn(),
  };
});

import { verifySignature } from '../../../src/core/index.js';
import { TestAuditTrail } from '../../utils/TestAuditTrail.js';

describe('AgentService Branch Coverage', () => {
  let repository: any;
  let didService: any;
  let vcService: any;
  let auditLogger: TestAuditTrail;
  let agentKeyRepository: any;
  let keyCustody: any;
  let credentialService: any;
  let service: AgentService;

  beforeEach(() => {
    repository = {
      findChallengeById: vi.fn(),
      markChallengeVerified: vi.fn(),
      listActiveServices: vi.fn(),
      getServiceByName: vi.fn(),
      findServiceByName: vi.fn(),
      createService: vi.fn(),
      createEnrollmentToken: vi.fn(),
      findEnrollmentTokenByHash: vi.fn(),
      burnEnrollmentTokenAtomically: vi.fn(),
      createChallenge: vi.fn(),
      findEnrollmentTokenById: vi.fn(),
    };
    didService = {
      resolveDID: vi.fn(),
      createDID: vi.fn(),
      prepareDIDCreation: vi.fn().mockResolvedValue({ stateJson: '{}', signingPayloadHex: 'ab'.repeat(32) }),
    };
    vcService = { findActiveBySubjectDid: vi.fn(), issueVC: vi.fn() };
    auditLogger = new TestAuditTrail();
    agentKeyRepository = { create: vi.fn(), findByDid: vi.fn() };
    keyCustody = {
      generateAndEncrypt: vi.fn(),
      sign: vi.fn(),
      signWith: vi.fn((_encrypted: unknown, use: (key: string) => unknown) => use('mock-private-key')),
    };
    credentialService = {
      issuerDid: 'did:key:z6MkHelixIssuer',
      issueAttestations: vi.fn().mockResolvedValue([{ id: 'urn:uuid:attestation' }]),
    };
    service = new AgentService(
      repository,
      didService,
      vcService,
      auditLogger,
      agentKeyRepository,
      keyCustody,
      credentialService,
    );
    vi.mocked(verifySignature).mockReset();
  });

  describe('generateEnrollmentToken branches', () => {
    it('uses empty requestedDomains if not provided', async () => {
        await service.generateEnrollmentToken({ agentName: 'A1', requestedScopes: [] }, 'req-1');
        expect(repository.createEnrollmentToken).toHaveBeenCalledWith(expect.objectContaining({
            requestedDomains: '[]'
        }));
    });
  });

  describe('processOnboardCreateChallenge branches', () => {
    it('throws for invalid public key hex', async () => {
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: 'invalid' }, 'req-1'))
          .rejects.toMatchObject({ code: 'INVALID_PUBLIC_KEY' });
    });

    it('throws for invalid domain URL', async () => {
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64), domains: ['ftp://bad.com'] }, 'req-1'))
          .rejects.toMatchObject({ code: 'INVALID_SERVICE_ENDPOINT_URL' });
    });

    it('accepts http and bare-host domains', async () => {
        repository.findEnrollmentTokenByHash.mockResolvedValue(null);
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64), domains: ['http://a.com', 'example.com'] }, 'req-1'))
          .rejects.toThrow(EnrollmentTokenNotFoundError);
    });

    it('throws EnrollmentTokenNotFoundError if not found', async () => {
        repository.findEnrollmentTokenByHash.mockResolvedValue(null);
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64) }, 'req-1'))
          .rejects.toThrow(EnrollmentTokenNotFoundError);
    });

    it('throws EnrollmentTokenAlreadyUsedError if used', async () => {
        repository.findEnrollmentTokenByHash.mockResolvedValue({ usedAt: new Date() });
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64) }, 'req-1'))
          .rejects.toThrow(EnrollmentTokenAlreadyUsedError);
    });

    it('throws EnrollmentTokenExpiredError if expired', async () => {
        repository.findEnrollmentTokenByHash.mockResolvedValue({ expiresAt: new Date(Date.now() - 10000) });
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64) }, 'req-1'))
          .rejects.toThrow(EnrollmentTokenExpiredError);
    });

    it('throws EnrollmentTokenAlreadyUsedError if burn fails', async () => {
        repository.findEnrollmentTokenByHash.mockResolvedValue({ expiresAt: new Date(Date.now() + 10000) });
        repository.burnEnrollmentTokenAtomically.mockResolvedValue(false);
        await expect(service.processOnboardCreateChallenge({ enrollmentToken: 't1', publicKeyHex: '0'.repeat(64) }, 'req-1'))
          .rejects.toThrow(EnrollmentTokenAlreadyUsedError);
    });
  });

  describe('processOnboardVerify branches', () => {
    it('throws ChallengeNotFoundError if missing or wrong purpose', async () => {
        repository.findChallengeById.mockResolvedValue(null);
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(ChallengeNotFoundError);

        repository.findChallengeById.mockResolvedValue({ purpose: 'user_verification' });
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(ChallengeNotFoundError);
    });

    it('throws ChallengeExpiredError if expired', async () => {
        repository.findChallengeById.mockResolvedValue({ purpose: 'agent_onboarding', expiresAt: new Date(Date.now() - 10000) });
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(ChallengeExpiredError);
    });

    it('throws ChallengeAlreadyVerifiedError if verifiedAt set', async () => {
        repository.findChallengeById.mockResolvedValue({ purpose: 'agent_onboarding', expiresAt: new Date(Date.now() + 10000), verifiedAt: new Date() });
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(ChallengeAlreadyVerifiedError);
    });

    it('throws ChallengeSignatureInvalidError if signature format bad', async () => {
        repository.findChallengeById.mockResolvedValue({ purpose: 'agent_onboarding', expiresAt: new Date(Date.now() + 10000) });
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: 'short' }, 'req-1'))
          .rejects.toThrow(ChallengeSignatureInvalidError);
    });

    it('throws ChallengeSignatureInvalidError if signature verification fails', async () => {
        repository.findChallengeById.mockResolvedValue({ 
            purpose: 'agent_onboarding', 
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: '00'
        });
        vi.mocked(verifySignature).mockResolvedValue(false);
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(ChallengeSignatureInvalidError);
    });

    it('throws AgentAlreadyOnboardedError if createDID reports a duplicate DID', async () => {
        repository.findChallengeById.mockResolvedValue({ 
            purpose: 'agent_onboarding', 
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: '00'
        });
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockRejectedValue(new HelixError(ErrorCode.DID_ALREADY_EXISTS, 'conflict', 409));
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toThrow(AgentAlreadyOnboardedError);
    });

    it('preserves non-duplicate DID creation failures', async () => {
        repository.findChallengeById.mockResolvedValue({
            purpose: 'agent_onboarding',
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: '00'
        });
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockRejectedValue(new HelixError(ErrorCode.HEDERA_ANCHOR_FAILED, 'HCS failed', 502));
        await expect(service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1'))
          .rejects.toMatchObject({ code: ErrorCode.HEDERA_ANCHOR_FAILED, message: 'HCS failed' });
    });

    it('handles onboarding without enrollment token (fallback scopes)', async () => {
        repository.findChallengeById.mockResolvedValue({ 
            purpose: 'agent_onboarding', 
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: '00',
            enrollmentTokenId: null
        });
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockResolvedValue({ did: 'did:1', hederaTransactionId: 'tx' });

        const res = await service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1');
        expect(res).toEqual({ agentDid: 'did:1', hederaTransactionId: 'tx', vcId: 'urn:uuid:attestation', attestations: [{ id: 'urn:uuid:attestation' }] });
        // KYA-OS story F-1: no identity credential (Harish, 2026-11-30); the fallback scope becomes one
        // attestation carrying the default delegation depth limit.
        expect(credentialService.issueAttestations).toHaveBeenCalledWith(
          { agentDid: 'did:1', capabilities: ['read:orders'], validUntil: null, maxDelegationDepth: 0 },
          'req-1',
        );
        expect(vcService.issueVC).not.toHaveBeenCalled();
    });

    it("attests every requested scope with the token's delegation depth limit; no scopes, no credential id", async () => {
        repository.findChallengeById.mockResolvedValue({
            purpose: 'agent_onboarding',
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: '00',
            enrollmentTokenId: 'tok-1',
        });
        repository.findEnrollmentTokenById.mockResolvedValue({
            agentName: 'billing-agent',
            requestedScopes: JSON.stringify(['read:orders', 'write:orders']),
            maxDelegationDepth: 2,
            expiresAt: new Date('2027-01-01T00:00:00Z'),
        });
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockResolvedValue({ did: 'did:1', hederaTransactionId: 'tx' });

        const res = await service.processOnboardVerify({ challengeId: 'c1', signature: '0'.repeat(128) }, 'req-1');
        expect(res.agentDid).toBe('did:1');
        expect(credentialService.issueAttestations).toHaveBeenCalledWith(
          { agentDid: 'did:1', capabilities: ['read:orders', 'write:orders'], validUntil: new Date('2027-01-01T00:00:00Z'), maxDelegationDepth: 2 },
          'req-1',
        );

        // A token with no scopes: nothing to issue, so no credential id.
        repository.findChallengeById.mockResolvedValue({ purpose: 'agent_onboarding', expiresAt: new Date(Date.now() + 10000), nonce: '00', pendingPublicKeyHex: '00', enrollmentTokenId: 'tok-2' });
        repository.findEnrollmentTokenById.mockResolvedValue({ agentName: 'bare', requestedScopes: '[]', expiresAt: null });
        credentialService.issueAttestations.mockResolvedValueOnce([]);
        const bare = await service.processOnboardVerify({ challengeId: 'c2', signature: '0'.repeat(128) }, 'req-2');
        expect(bare).toEqual({ agentDid: 'did:1', hederaTransactionId: 'tx', attestations: [] });
        expect(credentialService.issueAttestations).toHaveBeenLastCalledWith({ agentDid: 'did:1', capabilities: [], validUntil: null, maxDelegationDepth: 0 }, 'req-2');
    });
  });

  describe('onboardWithCustody', () => {
    function challengeFor(tokenId: string, withDidCreate: boolean) {
        return {
            purpose: 'agent_onboarding',
            expiresAt: new Date(Date.now() + 10000),
            nonce: '00',
            pendingPublicKeyHex: 'ab'.repeat(32),
            pendingDomains: '[]',
            pendingDidCreateStateJson: withDidCreate ? '{}' : null,
            enrollmentTokenId: tokenId,
        };
    }

    it("makes and keeps the agent's key, and answers with its attestations and the first one's id; no identity credential", async () => {
        keyCustody.generateAndEncrypt.mockReturnValue({ publicKey: 'ab'.repeat(32), encrypted: { ciphertext: 'c' } });
        keyCustody.signWith.mockResolvedValue('0'.repeat(128));
        repository.findEnrollmentTokenByHash.mockResolvedValue({ id: 'tok-1', usedAt: null, expiresAt: null });
        repository.burnEnrollmentTokenAtomically.mockResolvedValue(true);
        repository.findChallengeById.mockResolvedValue(challengeFor('tok-1', true));
        repository.findEnrollmentTokenById.mockResolvedValue({ agentName: 'orders', requestedScopes: '["read:orders"]', maxDelegationDepth: 1, expiresAt: null });
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockResolvedValue({ did: 'did:1', hederaTransactionId: 'tx' });

        const result = await service.onboardWithCustody({ enrollmentToken: 'enroll:x', domains: ['orders.example'] }, 'req-1');
        expect(result).toEqual({ agentDid: 'did:1', vcId: 'urn:uuid:attestation', attestations: [{ id: 'urn:uuid:attestation' }] });
        expect(agentKeyRepository.create).toHaveBeenCalledWith({ did: 'did:1', subjectType: 'agent', ciphertext: 'c' });
        // The challenge nonce and the DID creation payload are both signed with the held key.
        expect(keyCustody.signWith).toHaveBeenCalledTimes(2);
        expect(credentialService.issueAttestations).toHaveBeenCalledWith({ agentDid: 'did:1', capabilities: ['read:orders'], validUntil: null, maxDelegationDepth: 1 }, 'req-1');
    });

    it('signs no DID creation payload when there is none, and names no credential when nothing was issued', async () => {
        keyCustody.generateAndEncrypt.mockReturnValue({ publicKey: 'ab'.repeat(32), encrypted: { ciphertext: 'c' } });
        keyCustody.signWith.mockResolvedValue('0'.repeat(128));
        didService.prepareDIDCreation.mockResolvedValue({ stateJson: '{}', signingPayloadHex: '' });
        repository.findEnrollmentTokenByHash.mockResolvedValue({ id: 'tok-2', usedAt: null, expiresAt: null });
        repository.burnEnrollmentTokenAtomically.mockResolvedValue(true);
        repository.findChallengeById.mockResolvedValue(challengeFor('tok-2', false));
        repository.findEnrollmentTokenById.mockResolvedValue({ agentName: 'bare', requestedScopes: '[]', expiresAt: null });
        credentialService.issueAttestations.mockResolvedValueOnce([]);
        vi.mocked(verifySignature).mockResolvedValue(true);
        didService.createDID.mockResolvedValue({ did: 'did:2', hederaTransactionId: 'tx' });

        expect(await service.onboardWithCustody({ enrollmentToken: 'enroll:y' }, 'req-2')).toEqual({ agentDid: 'did:2', attestations: [] });
        expect(keyCustody.signWith).toHaveBeenCalledTimes(1);
    });
  });

  describe('mapAgentError branches', () => {
    it('returns 500 for generic error', () => {
        const res = mapAgentError(new Error('boom'));
        expect(res.statusCode).toBe(500);
    });
  });

  describe('verifyUserChallenge branches', () => {
    it('returns existing VC if found', async () => {
      repository.findChallengeById.mockResolvedValue({ 
        purpose: 'user_verification', 
        expiresAt: new Date(Date.now() + 10000),
        nonce: '00'.repeat(32),
        did: 'did:1'
      });
      didService.resolveDID.mockResolvedValue({ verificationMethod: [{ type: 'Ed25519VerificationKey2020', publicKeyHex: '00'.repeat(32) }] });
      vi.mocked(verifySignature).mockResolvedValue(true);
      vcService.findActiveBySubjectDid.mockResolvedValue({ id: 'vc-active' });

      const res = await service.verifyUserChallenge('c1', { signature: '0'.repeat(128) }, 'req-1');
      expect(res.vc?.id).toBe('vc-active');
    });

    it('issues a user VC if none exists after challenge verification', async () => {
      repository.findChallengeById.mockResolvedValue({
        purpose: 'user_verification',
        expiresAt: new Date(Date.now() + 10000),
        nonce: '00'.repeat(32),
        did: 'did:hedera:testnet:user-1'
      });
      didService.resolveDID.mockResolvedValue({
        verificationMethod: [{ type: 'Ed25519VerificationKey2020', publicKeyHex: '00'.repeat(32) }]
      });
      vi.mocked(verifySignature).mockResolvedValue(true);
      vcService.findActiveBySubjectDid.mockResolvedValue(null);
      vcService.issueVC.mockResolvedValue({ vc: { id: 'new-vc' } });

      const res = await service.verifyUserChallenge('c1', { signature: '0'.repeat(128) }, 'req-1');

      expect(repository.markChallengeVerified).toHaveBeenCalledWith('c1');
      expect(vcService.issueVC).toHaveBeenCalledWith({
        subjectDid: 'did:hedera:testnet:user-1',
        subjectType: 'user',
        userId: 'did:hedera:testnet:user-1',
        expiresInSeconds: 7_776_000
      }, 'req-1');
      expect(res).toEqual({
        did: 'did:hedera:testnet:user-1',
        verified: true,
        vc: { id: 'new-vc' }
      });
    });
  });
});
