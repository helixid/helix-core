import type { SignedCapabilityAttestation } from '../../core/index.js';

export interface EnrollmentTokenResult {
  token: string;
  /** Absent when the token has no expiry. */
  expiresAt?: string;
}

export interface ChallengeResult {
  challengeId: string;
  nonce: string;
  expiresAt: string;
  didCreateSigningPayloadHex?: string;
}

/**
 * KYA-OS story F-1: onboarding issues one capability attestation per scope,
 * each carrying the agent's delegation depth limit. The agent has no identity
 * credential (Harish, 2026-11-30). `vcId` is the first attestation's id,
 * absent when the agent has no scopes.
 */
export interface OnboardVerifyResult {
  agentDid: string;
  hederaTransactionId: string;
  vcId?: string;
  attestations: SignedCapabilityAttestation[];
}

export interface OnboardWithCustodyResult {
  agentDid: string;
  /** The first capability attestation's id; absent when the agent has no scopes. */
  vcId?: string;
  attestations: SignedCapabilityAttestation[];
}

export interface UserChallengeVerifyResult {
  did: string;
  verified: true;
  vc?: Record<string, unknown>;
}

export interface IAgentService {
  generateEnrollmentToken(
    input: {
      agentName: string;
      requestedScopes: string[];
      requestedDomains?: string[];
      expiry?: number | null;
      /** 0 to 5, default 0; written into every base visa the redeemed agent gets. */
      maxDelegationDepth?: number;
    },
    requestId: string,
  ): Promise<EnrollmentTokenResult>;
  processOnboardCreateChallenge(
    input: { enrollmentToken: string; publicKeyHex: string; domains?: string[] },
    requestId: string,
  ): Promise<ChallengeResult>;
  processOnboardVerify(
    input: { challengeId: string; signature: string; didCreateSignature?: string },
    requestId: string,
  ): Promise<OnboardVerifyResult>;
  onboardWithCustody(
    input: { enrollmentToken: string; domains?: string[]; expiry?: number },
    requestId: string,
  ): Promise<OnboardWithCustodyResult>;
  issueUserChallenge(
    input: { did: string; purpose: 'user_verification' },
    requestId: string,
  ): Promise<ChallengeResult>;
  verifyUserChallenge(
    challengeId: string,
    input: { signature: string },
    requestId: string,
  ): Promise<UserChallengeVerifyResult>;
}
