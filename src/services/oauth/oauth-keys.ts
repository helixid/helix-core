// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * The OAuth authorization server's token-signing key: its own Ed25519 key,
 * never the issuer key (HELIX_SIGNING_KEY) or the audit recorder's key, as an
 * L1-C `EnvSigner`, plus the public JWKs `/oauth/jwks.json` publishes (the
 * current key and the retired ones still verifying unexpired tokens).
 */

import type { Config } from '../../core/config/index.js';
import { derivePublicKey, generateKeyPair, normalizeEd25519PrivateKeyHex, publicKeyToMultibase } from '../../core/crypto/keys.js';
import { base64UrlDecodeStrict, publicKeyHexToJwk, type Ed25519PublicJwk } from '../../core/crypto/jws.js';
import { EnvSigner, type Signer } from '../../core/crypto/signer.js';
import { ErrorCode } from '../../core/errors/codes.js';
import { HelixError } from '../../core/errors/HelixError.js';

export type OAuthKeyConfig = Pick<
  Config,
  | 'NODE_ENV'
  | 'HELIX_SIGNING_KEY'
  | 'AUDIT_RECORDER_SIGNING_KEY'
  | 'HELIX_OAUTH_SIGNING_KEY'
  | 'HELIX_OAUTH_SIGNER_DID'
  | 'HELIX_OAUTH_SIGNING_KID'
  | 'HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS'
>;

/** The default key fragment: tokens carry kid `<signer DID>#oauth-1`. */
export const DEFAULT_OAUTH_SIGNING_KID = 'oauth-1';

/** A public signing key as `/oauth/jwks.json` lists it; `kid` is the full `<DID>#<fragment>` tokens carry. */
export interface OAuthPublicJwk extends Ed25519PublicJwk {
  kid: string;
  alg: 'EdDSA';
  use: 'sig';
}

export interface OAuthSigningKey {
  signer: Signer;
  /** The current key, the one new tokens are signed with. */
  publicJwk: OAuthPublicJwk;
  /** Retired keys, still verifying the tokens they signed until those expire. */
  previousPublicJwks: OAuthPublicJwk[];
}

function configurationError(message: string): HelixError {
  return new HelixError(ErrorCode.OAUTH_CONFIGURATION_INVALID, message, 500);
}

/** HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: a JSON array of Ed25519 public JWKs, each with its kid. */
export function parsePreviousOAuthKeys(value: string | undefined, currentKid: string): OAuthPublicJwk[] {
  if (value === undefined || value.trim() === '') return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw configurationError('HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS must be a JSON array of Ed25519 public JWKs');
  }
  if (!Array.isArray(parsed)) throw configurationError('HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS must be a JSON array of Ed25519 public JWKs');
  const seen = new Set<string>([currentKid]);
  return parsed.map((entry, index) => {
    const jwk = entry as Partial<Record<string, unknown>> | null;
    const where = `HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS[${index}]`;
    if (typeof jwk !== 'object' || jwk === null || Array.isArray(jwk)) throw configurationError(`${where} must be a JWK object`);
    if (jwk['kty'] !== 'OKP' || jwk['crv'] !== 'Ed25519') throw configurationError(`${where} must be an Ed25519 (OKP) public key`);
    if (jwk['d'] !== undefined) throw configurationError(`${where} must be a public key: it carries the private part d`);
    const x = jwk['x'];
    if (typeof x !== 'string' || base64UrlDecodeStrict(x)?.length !== 32) throw configurationError(`${where}.x must be 32 bytes in base64url`);
    const kid = jwk['kid'];
    if (typeof kid !== 'string' || kid.length === 0 || kid.length > 512) throw configurationError(`${where}.kid is required`);
    if (seen.has(kid)) throw configurationError(`${where}.kid ${kid} is listed twice (or is the current key's)`);
    seen.add(kid);
    return { kty: 'OKP', crv: 'Ed25519', x, kid, alg: 'EdDSA', use: 'sig' };
  });
}

/**
 * The authorization server's signing key from configuration. Unset outside
 * production, a per-process key is generated (issued tokens then stop
 * verifying at the next restart); unset in production, this throws, so a
 * server registering the plugin refuses to start.
 */
export function createOAuthSigningKey(config: OAuthKeyConfig): OAuthSigningKey {
  let secret = config.HELIX_OAUTH_SIGNING_KEY;
  if (secret === undefined) {
    if (config.NODE_ENV === 'production') {
      throw configurationError('HELIX_OAUTH_SIGNING_KEY is required in production: the OAuth authorization server signs access tokens with its own key');
    }
    secret = generateKeyPair().privateKey;
  }
  const normalized = normalizeEd25519PrivateKeyHex(secret);
  if (normalized === null) throw configurationError('HELIX_OAUTH_SIGNING_KEY must be an Ed25519 private key in hex');
  if (normalized === normalizeEd25519PrivateKeyHex(config.HELIX_SIGNING_KEY)) {
    throw configurationError('HELIX_OAUTH_SIGNING_KEY must not be the issuer key (HELIX_SIGNING_KEY)');
  }
  if (config.AUDIT_RECORDER_SIGNING_KEY !== undefined && normalized === normalizeEd25519PrivateKeyHex(config.AUDIT_RECORDER_SIGNING_KEY)) {
    throw configurationError('HELIX_OAUTH_SIGNING_KEY must not be the audit recorder key (AUDIT_RECORDER_SIGNING_KEY)');
  }
  const publicKeyHex = derivePublicKey(normalized);
  const did = config.HELIX_OAUTH_SIGNER_DID ?? `did:key:${publicKeyToMultibase(publicKeyHex)}`;
  const signer = new EnvSigner({
    did,
    kid: config.HELIX_OAUTH_SIGNING_KID ?? DEFAULT_OAUTH_SIGNING_KID,
    envVar: 'HELIX_OAUTH_SIGNING_KEY',
    env: { HELIX_OAUTH_SIGNING_KEY: normalized },
  });
  const kid = signer.verificationMethodId;
  const publicJwk: OAuthPublicJwk = { ...publicKeyHexToJwk(publicKeyHex, kid), kid, alg: 'EdDSA', use: 'sig' };
  return { signer, publicJwk, previousPublicJwks: parsePreviousOAuthKeys(config.HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS, kid) };
}
