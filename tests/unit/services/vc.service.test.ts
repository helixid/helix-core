// Copyright 2026 DgVerse LLP
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { VCService } from '../../../src/services/vc/vc.service.js';
import { TestAuditTrail } from '../../utils/TestAuditTrail.js';
import { ErrorCode, buildDIDDocument, createStatusList, derivePublicKey, getBit } from '../../../src/core/index.js';

describe('VCService Branch Coverage', () => {
  let repository: any;
  let didService: any;
  let auditLogger: TestAuditTrail;
  let service: VCService;
  const validStatusList = createStatusList();
  const signingKey = 'a'.repeat(64);
  const issuerDid = 'did:hedera:testnet:testissuer';
  const issuerDocument = buildDIDDocument(issuerDid, derivePublicKey(signingKey));

  beforeEach(() => {
    repository = {
      createVc: vi.fn(),
      findByVcId: vi.fn(),
      findActiveBySubjectDid: vi.fn(),
      updateRevocation: vi.fn(),
      createStatusList: vi.fn(),
      findStatusListById: vi.fn(),
      claimNextIndex: vi.fn(),
      revokeVc: vi.fn(),
      markAsRenewed: vi.fn(),
      findActiveStatusList: vi.fn(),
      findActiveByIdentity: vi.fn().mockResolvedValue([]),
      findActiveChildren: vi.fn().mockResolvedValue([]),
    };
    didService = {
      resolveDID: vi.fn().mockImplementation((did: string) => {
        if (did === issuerDid) return Promise.resolve({ didDocument: issuerDocument });
        return Promise.resolve({});
      }),
    };
    auditLogger = new TestAuditTrail();
    service = new VCService(
      repository,
      didService,
      auditLogger,
      signingKey,
      issuerDid,
      'http://localhost',
    );
  });

  describe('findActiveBySubjectDid', () => {
    it('returns null when no active VC exists', async () => {
      repository.findActiveBySubjectDid.mockResolvedValue([]);

      await expect(service.findActiveBySubjectDid('did:1')).resolves.toBeNull();
    });

    it('returns the only active VC and parses JSON strings', async () => {
      repository.findActiveBySubjectDid.mockResolvedValue([
        { vcJson: JSON.stringify({ id: 'vc-new' }) },
      ]);

      await expect(
        service.findActiveBySubjectDid('did:1', 'AgentIdentityCredential'),
      ).resolves.toEqual({ id: 'vc-new' });
    });

    it('throws VP_MULTIPLE_ACTIVE_VC when active matches are ambiguous', async () => {
      repository.findActiveBySubjectDid.mockResolvedValue([
        { vcJson: { id: 'vc-1' } },
        { vcJson: { id: 'vc-2' } },
      ]);

      await expect(
        service.findActiveBySubjectDid('did:1', 'AgentIdentityCredential'),
      ).rejects.toMatchObject({ code: ErrorCode.VP_MULTIPLE_ACTIVE_VC });
    });

    it('findActiveByVcIdForSubject returns a matching active VC only', async () => {
      repository.findByVcId.mockResolvedValue({
        vcId: 'vc-1',
        subjectDid: 'did:1',
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
        vcJson: { id: 'vc-1', type: ['VerifiableCredential', 'AgentIdentityCredential'] },
      });

      await expect(
        service.findActiveByVcIdForSubject('vc-1', 'did:1', 'AgentIdentityCredential'),
      ).resolves.toEqual({ id: 'vc-1', type: ['VerifiableCredential', 'AgentIdentityCredential'] });
      await expect(
        service.findActiveByVcIdForSubject('vc-1', 'did:other', 'AgentIdentityCredential'),
      ).resolves.toBeNull();
      await expect(
        service.findActiveByVcIdForSubject('vc-1', 'did:1', 'HelixUserCredential'),
      ).resolves.toBeNull();
    });
  });

  describe('record lookup branches', () => {
    it('returns null and computed statuses from findRecordByVcId', async () => {
      repository.findByVcId.mockResolvedValueOnce(null);
      await expect(service.findRecordByVcId('missing')).resolves.toBeNull();

      repository.findByVcId.mockResolvedValueOnce({
        vcId: 'vc:active',
        vcJson: { id: 'vc:active' },
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
      });
      await expect(service.findRecordByVcId('vc:active')).resolves.toMatchObject({
        vcId: 'vc:active',
        status: 'active',
      });

      repository.findByVcId.mockResolvedValueOnce({
        vcId: 'vc:revoked',
        vcJson: { id: 'vc:revoked' },
        revokedAt: new Date(),
        expiresAt: new Date(Date.now() + 60_000),
      });
      await expect(service.findRecordByVcId('vc:revoked')).resolves.toMatchObject({
        status: 'revoked',
      });

      repository.findByVcId.mockResolvedValueOnce({
        vcId: 'vc:expired',
        vcJson: { id: 'vc:expired' },
        revokedAt: null,
        expiresAt: new Date(Date.now() - 60_000),
      });
      await expect(service.findRecordByVcId('vc:expired')).resolves.toMatchObject({
        status: 'expired',
      });
    });
  });

  describe('issueVC branches', () => {
    it('throws STATUS_LIST_INDEX_EXHAUSTED if list full', async () => {
      repository.findStatusListById.mockResolvedValue({ id: 'l1', nextIndex: 131072 });
      await expect(
        service.issueVC({ subjectDid: 'did:1', subjectType: 'user', userId: 'u1' }, 'req-1'),
      ).rejects.toMatchObject({ code: ErrorCode.STATUS_LIST_INDEX_EXHAUSTED });
    });

    it('throws VALIDATION_ERROR for a user credential carrying scopes or an agent name, or no userId', async () => {
      for (const bad of [
        { subjectDid: 'did:1', subjectType: 'user', userId: 'u1', privilegeScopes: ['read'] },
        { subjectDid: 'did:1', subjectType: 'user', userId: 'u1', privilegeScopes: [] },
        { subjectDid: 'did:1', subjectType: 'user', userId: 'u1', agentName: 'A' },
        { subjectDid: 'did:1', subjectType: 'user', userId: '' },
        { subjectDid: 'did:1', subjectType: 'user' },
      ]) {
        await expect(service.issueVC(bad as never, 'req-1')).rejects.toMatchObject({ code: ErrorCode.VALIDATION_ERROR });
      }
      expect(didService.resolveDID).not.toHaveBeenCalled();
    });

    it('refuses an agent credential, or any subject type but user, before touching the DID or the status list', async () => {
      for (const subjectType of ['agent', 'service', undefined]) {
        await expect(
          service.issueVC({ subjectDid: 'did:1', subjectType, agentName: 'A', privilegeScopes: ['read'] } as never, 'req-1'),
        ).rejects.toMatchObject({ code: ErrorCode.VALIDATION_ERROR, httpStatus: 400, message: expect.stringContaining('agents receive capability attestations') });
      }
      expect(didService.resolveDID).not.toHaveBeenCalled();
      expect(repository.claimNextIndex).not.toHaveBeenCalled();
    });

    it('issues a HelixUserCredential naming the user, and stores no scopes', async () => {
      repository.findStatusListById.mockResolvedValue({
        id: 'l1',
        nextIndex: 0,
        encodedList: validStatusList,
      });
      repository.claimNextIndex.mockResolvedValue({ list: { id: 'l1' }, claimedIndex: 0 });
      repository.createVc.mockResolvedValue({ vcId: 'v1', vcJson: {} });

      const result = await service.issueVC({ subjectDid: 'did:1', subjectType: 'user', userId: 'u1' }, 'req-1');
      expect(result.vcId).toMatch(/^vc:helix:/);
      expect(result.vc.type).toEqual(['VerifiableCredential', 'HelixUserCredential']);
      expect(result.vc.credentialSubject).toEqual({ id: 'did:1', type: 'HelixUser', userId: 'u1' });
      const stored = repository.createVc.mock.calls[0][0];
      expect(stored).toMatchObject({ subjectType: 'user', vcType: 'HelixUserCredential' });
      expect(stored).not.toHaveProperty('privilegeScopes');
    });

    it('throws ISSUER_SIGNING_KEY_MISMATCH before claiming an index if issuer DID key differs', async () => {
      const mismatchedIssuerDocument = buildDIDDocument(issuerDid, derivePublicKey('b'.repeat(64)));
      didService.resolveDID.mockImplementation((did: string) => {
        if (did === issuerDid) return Promise.resolve({ didDocument: mismatchedIssuerDocument });
        return Promise.resolve({});
      });
      repository.findStatusListById.mockResolvedValue({
        id: 'l1',
        nextIndex: 0,
        encodedList: validStatusList,
      });

      await expect(
        service.issueVC({ subjectDid: 'did:1', subjectType: 'user', userId: 'u1' }, 'req-1'),
      ).rejects.toMatchObject({ code: ErrorCode.ISSUER_SIGNING_KEY_MISMATCH });
      expect(repository.claimNextIndex).not.toHaveBeenCalled();
      expect(repository.createVc).not.toHaveBeenCalled();
    });
  });

  describe('revokeVC branches', () => {
    it('fails when the platform status list is missing', async () => {
      repository.findByVcId.mockResolvedValue({ vcId: 'v1', revokedAt: null, statusListIndex: 5, vcJson: {} });
      repository.findStatusListById.mockResolvedValue(null);
      await expect(service.revokeVC('v1', 'req-1')).rejects.toThrow('Status list missing during revocation');
    });

    it('a failure to record the audit event never breaks the revocation (rejected or thrown)', async () => {
      const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      repository.findStatusListById.mockResolvedValue({ encodedList: validStatusList });
      repository.revokeVc.mockResolvedValue({ revokedAt: new Date() });
      const failing = (record: () => Promise<unknown>) =>
        new VCService(repository, didService, { record } as never, signingKey, issuerDid, 'http://localhost');
      repository.findByVcId.mockResolvedValue({ vcId: 'v1', subjectDid: 'did:key:z6MkSubject', revokedAt: null, statusListIndex: 5, vcJson: {} });
      await expect(failing(() => Promise.reject(new Error('sink down'))).revokeVC('v1', 'req-1')).resolves.toMatchObject({ vcId: 'v1', revoked: true });
      await expect(failing(() => { throw 'boom'; }).revokeVC('v1', 'req-1')).resolves.toMatchObject({ vcId: 'v1', revoked: true });
      await new Promise((resolve) => setImmediate(resolve));
      expect(errors).toHaveBeenCalledWith('AUDIT_RECORD_FAILED', 'sink down');
      expect(errors).toHaveBeenCalledWith('AUDIT_RECORD_FAILED', 'boom');
      errors.mockRestore();
    });

    it('throws VC_NOT_FOUND if record missing', async () => {
      repository.findByVcId.mockResolvedValue(null);
      await expect(service.revokeVC('v1', 'req-1')).rejects.toMatchObject({
        code: ErrorCode.VC_NOT_FOUND,
      });
    });

    it('throws VC_ALREADY_REVOKED if already revoked', async () => {
      repository.findByVcId.mockResolvedValue({ revokedAt: new Date() });
      await expect(service.revokeVC('v1', 'req-1')).rejects.toMatchObject({
        code: ErrorCode.VC_ALREADY_REVOKED,
      });
    });

    describe('which status bit it flips', () => {
      const listUrl = 'http://localhost/v1/status-list/helix-status-list-1';
      const ownStatus = (index: number) => ({ credentialStatus: { statusListIndex: String(index), statusListCredential: listUrl } });
      const flippedList = () => repository.revokeVc.mock.calls[0][2] as string;

      beforeEach(() => {
        repository.findStatusListById.mockResolvedValue({ encodedList: validStatusList });
        repository.revokeVc.mockResolvedValue({ revokedAt: new Date() });
      });

      it("flips the credential's own bit on this platform's list", async () => {
        repository.findByVcId.mockResolvedValue({ vcId: 'v1', revokedAt: null, statusListIndex: 5, vcJson: ownStatus(5) });
        await service.revokeVC('v1', 'req-1');
        expect(getBit(flippedList(), 5)).toBe(1);
        expect(getBit(flippedList(), 0)).toBe(0);
      });

      it('reads the status entry from JSON stored as a string (sqlite)', async () => {
        repository.findByVcId.mockResolvedValue({
          vcId: 'v1',
          revokedAt: null,
          statusListIndex: 5,
          vcJson: JSON.stringify(ownStatus(5)),
        });
        await service.revokeVC('v1', 'req-1');
        expect(getBit(flippedList(), 5)).toBe(1);
      });

      it("never flips bit 0 for a delegation without its own entry (placeholder index 0) -- that bit is another credential's", async () => {
        repository.findByVcId.mockResolvedValue({ vcId: 'vc:helix:delegation:1', revokedAt: null, statusListIndex: 0, vcJson: {} });
        await service.revokeVC('vc:helix:delegation:1', 'req-1');
        expect(repository.revokeVc).toHaveBeenCalledWith(
          'vc:helix:delegation:1',
          'helix-status-list-1',
          validStatusList,
        );
      });

      it("never flips a bit for a credential whose entry is on another issuer's list", async () => {
        repository.findByVcId.mockResolvedValue({
          vcId: 'v1',
          revokedAt: null,
          statusListIndex: 5,
          vcJson: { credentialStatus: { statusListIndex: '5', statusListCredential: 'https://sp.example/status/1' } },
        });
        await service.revokeVC('v1', 'req-1');
        expect(flippedList()).toBe(validStatusList);
      });
    });
  });

  describe('registerSignedVC status index', () => {
    const delegation = (credentialStatus?: Record<string, string>) => ({
      id: 'vc:helix:delegation:1',
      type: ['VerifiableCredential', 'DelegationCredential'],
      issuer: 'did:key:z6Mkparent',
      credentialSubject: { id: 'did:key:z6Mkchild', privilegeScopes: ['read'], delegatedFrom: 'did:key:z6Mkparent', delegationDepth: 1 },
      ...(credentialStatus ? { credentialStatus } : {}),
    });

    it("stores a delegation's own index when its entry is on this platform's list", async () => {
      await service.registerSignedVC(
        delegation({ statusListIndex: '7', statusListCredential: 'http://localhost/v1/status-list/helix-status-list-1' }) as never,
      );
      expect(repository.createVc).toHaveBeenCalledWith(expect.objectContaining({ statusListIndex: 7 }));
    });

    it('keeps the placeholder 0 for a delegation without its own entry', async () => {
      await service.registerSignedVC(delegation() as never);
      expect(repository.createVc).toHaveBeenCalledWith(expect.objectContaining({ statusListIndex: 0 }));
    });
  });

  describe('renewVC branches', () => {
    it('throws VC_NOT_FOUND if old VC missing', async () => {
      repository.findByVcId.mockResolvedValue(null);
      await expect(service.renewVC('v1', {}, 'req-1')).rejects.toMatchObject({
        code: ErrorCode.VC_NOT_FOUND,
      });
    });

    it('throws VC_ALREADY_REVOKED if old VC revoked', async () => {
      repository.findByVcId.mockResolvedValue({ revokedAt: new Date() });
      await expect(service.renewVC('v1', {}, 'req-1')).rejects.toMatchObject({
        code: ErrorCode.VC_ALREADY_REVOKED,
      });
    });

    it('renews VC successfully', async () => {
      const oldVc = {
        vcId: 'v1',
        subjectDid: 'd1',
        subjectType: 'user',
        userId: 'u1',
        statusListId: 'l1',
        statusListIndex: 0,
        vcJson: { type: ['VerifiableCredential', 'HelixUserCredential'], credentialSubject: { userId: 'u1' } },
        expiresAt: new Date(Date.now() + 100000),
      };
      repository.findByVcId.mockResolvedValue(oldVc);
      repository.findStatusListById.mockResolvedValue({
        id: 'l1',
        nextIndex: 1,
        encodedList: validStatusList,
      });
      repository.claimNextIndex.mockResolvedValue({ list: { id: 'l1' }, claimedIndex: 1 });
      repository.createVc.mockResolvedValue({ vcId: 'v2', vcJson: {} });

      const res = await service.renewVC('v1', {}, 'req-1');
      expect(res.vcId).toMatch(/^vc:helix:[0-9a-f]{24}$/);
      expect(res.vc.type).toEqual(['VerifiableCredential', 'HelixUserCredential']);
      expect(res.vc.credentialSubject).toMatchObject({ userId: 'u1' });
      expect(repository.markAsRenewed).toHaveBeenCalledWith('v1', res.vcId);
    });

    it('refuses to renew anything but a user credential, without issuing', async () => {
      for (const vcJson of [
        { type: ['VerifiableCredential', 'DelegationGrantCredential'], credentialSubject: { id: 'did:a', scopes: ['read'] } },
        { type: ['VerifiableCredential', 'CapabilityAttestationCredential'], credentialSubject: { id: 'did:a', capability: 'read' } },
        { type: ['VerifiableCredential', 'HelixUserCredential'], credentialSubject: {} },
        { credentialSubject: { userId: 'u1' } },
      ]) {
        repository.findByVcId.mockResolvedValue({ vcId: 'v1', subjectDid: 'did:a', subjectType: 'agent', revokedAt: null, vcJson });
        await expect(service.renewVC('v1', {}, 'req-1')).rejects.toMatchObject({ code: ErrorCode.VALIDATION_ERROR, httpStatus: 400 });
      }
      expect(repository.claimNextIndex).not.toHaveBeenCalled();
      expect(repository.markAsRenewed).not.toHaveBeenCalled();
    });
  });

  describe('getVC/getVCStatus branches', () => {
    it('handles not found in getVC', async () => {
      repository.findByVcId.mockResolvedValue(null);
      await expect(service.getVC('v1', 'req-1')).rejects.toMatchObject({
        code: ErrorCode.VC_NOT_FOUND,
      });
    });

    it('returns active status', async () => {
      repository.findByVcId.mockResolvedValue({
        vcId: 'v1',
        expiresAt: new Date(Date.now() + 10000),
        vcJson: { credentialSubject: {} },
      });
      const res = await service.getVCStatus('v1');
      expect(res).toBe('active');
      const details = await service.getVC('v1', 'req-1');
      expect(details.status).toBe('active');
    });

    it('returns revoked status', async () => {
      repository.findByVcId.mockResolvedValue({
        vcId: 'v1',
        revokedAt: new Date(),
        expiresAt: new Date(Date.now() + 10000),
        vcJson: { credentialSubject: {} },
      });
      const res = await service.getVCStatus('v1');
      expect(res).toBe('revoked');
      const details = await service.getVC('v1', 'req-1');
      expect(details.status).toBe('revoked');
    });

    it('returns expired status', async () => {
      repository.findByVcId.mockResolvedValue({
        vcId: 'v1',
        expiresAt: new Date(Date.now() - 10000),
        vcJson: { credentialSubject: {} },
      });
      const res = await service.getVCStatus('v1');
      expect(res).toBe('expired');
      const details = await service.getVC('v1', 'req-1');
      expect(details.status).toBe('expired');
    });
  });

  describe('claimStatusListEntry (the platform list legacy grants use: the Helix issuer\'s list, story L3-C)', () => {
    it('creates the list on first use, claims the next index and names the list URL', async () => {
      repository.findStatusListById.mockResolvedValue(null);
      repository.createStatusList.mockResolvedValue(undefined);
      repository.claimNextIndex.mockResolvedValue({ list: {}, claimedIndex: 0 });
      const entry = await service.claimStatusListEntry();
      expect(repository.createStatusList).toHaveBeenCalledWith('helix-status-list-1', expect.any(String));
      expect(entry).toMatchObject({ statusListIndex: 0, statusListCredentialUrl: expect.stringMatching(/\/v1\/status-list\/helix-status-list-1$/) });
    });

    it('claims on an existing list, and refuses a full one', async () => {
      repository.findStatusListById.mockResolvedValue({ listId: 'helix-status-list-1', encodedList: 'H4s', nextIndex: 7 });
      repository.claimNextIndex.mockResolvedValue({ list: {}, claimedIndex: 7 });
      expect((await service.claimStatusListEntry()).statusListIndex).toBe(7);
      repository.findStatusListById.mockResolvedValue({ listId: 'helix-status-list-1', encodedList: 'H4s', nextIndex: 131072 });
      await expect(service.claimStatusListEntry()).rejects.toMatchObject({ code: ErrorCode.STATUS_LIST_INDEX_EXHAUSTED });
    });
  });

  describe('createStatusList', () => {
    it('creates the row and returns its id and bits; serving lists is the StatusListService\'s (story L3-C)', async () => {
      repository.createStatusList.mockResolvedValue(undefined);
      const created = await service.createStatusList({ listId: 'l1', length: 64 });
      expect(created.listId).toBe('l1');
      expect(repository.createStatusList).toHaveBeenCalledWith('l1', created.encodedList);
      expect((await service.createStatusList()).listId).toBe('helix-status-list-1');
    });
  });
});
