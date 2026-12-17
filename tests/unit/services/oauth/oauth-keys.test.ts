// Copyright 2026 DgVerse LLP
// The OAuth authorization server's signing key, its input rules, and its configuration.
import { describe, expect, it } from 'vitest';
import { derivePublicKey, loadConfig, publicKeyHexToJwk, publicKeyToMultibase, signJws, verifyJws } from '../../../../src/core/index.js';
import { createOAuthSigningKey, parsePreviousOAuthKeys, type OAuthKeyConfig } from '../../../../src/services/oauth/oauth-keys.js';
import {
  OAuthError,
  canonicalResource,
  isScopeToken,
  matchRedirectUri,
  parseScopeParameter,
  readLoginUrl,
  readRedirectUri,
} from '../../../../src/services/oauth/oauth-validation.js';

const KEYS: OAuthKeyConfig = {
  NODE_ENV: 'test',
  HELIX_SIGNING_KEY: '1'.repeat(64),
  AUDIT_RECORDER_SIGNING_KEY: '2'.repeat(64),
  HELIX_OAUTH_SIGNING_KEY: '9'.repeat(64),
  HELIX_OAUTH_SIGNER_DID: undefined,
  HELIX_OAUTH_SIGNING_KID: undefined,
  HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: undefined,
};

const retiredJwk = (kid: string, hex = '8'.repeat(64)) => ({ ...publicKeyHexToJwk(derivePublicKey(hex)), kid });

describe('OAuth signing key', () => {
  it('signs as the did:key of its key with kid oauth-1 by default, and its JWK verifies what it signs', async () => {
    const key = createOAuthSigningKey(KEYS);
    const multibase = publicKeyToMultibase(derivePublicKey('9'.repeat(64)));
    expect(key.signer.did).toBe(`did:key:${multibase}`);
    expect(key.publicJwk.kid).toBe(`did:key:${multibase}#oauth-1`);
    expect(key.publicJwk).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig' });
    expect(key.previousPublicJwks).toEqual([]);
    const jws = await signJws({ hello: 'world' }, key.signer);
    expect(verifyJws(jws, key.publicJwk).payload).toEqual({ hello: 'world' });
  });

  it('takes a configured DID and key fragment', () => {
    const key = createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNER_DID: 'did:web:api.helix.test', HELIX_OAUTH_SIGNING_KID: 'oauth-2026' });
    expect(key.publicJwk.kid).toBe('did:web:api.helix.test#oauth-2026');
  });

  it('generates a per-process key outside production, and refuses to start without one in production', () => {
    const first = createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNING_KEY: undefined });
    const second = createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNING_KEY: undefined });
    expect(first.publicJwk.x).not.toBe(second.publicJwk.x);
    expect(() => createOAuthSigningKey({ ...KEYS, NODE_ENV: 'production', HELIX_OAUTH_SIGNING_KEY: undefined })).toThrow(/required in production/);
  });

  it('refuses the issuer key and the audit recorder key', () => {
    expect(() => createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNING_KEY: '1'.repeat(64) })).toThrow(/issuer key/);
    expect(() => createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNING_KEY: '2'.repeat(64) })).toThrow(/audit recorder key/);
    expect(() => createOAuthSigningKey({ ...KEYS, AUDIT_RECORDER_SIGNING_KEY: undefined })).not.toThrow();
    expect(() => createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_SIGNING_KEY: 'zz' })).toThrow(/Ed25519 private key/);
  });

  it('publishes retired public keys beside the current one', () => {
    const key = createOAuthSigningKey({ ...KEYS, HELIX_OAUTH_PREVIOUS_PUBLIC_KEYS: JSON.stringify([retiredJwk('did:web:api.helix.test#oauth-0')]) });
    expect(key.previousPublicJwks).toEqual([{ ...retiredJwk('did:web:api.helix.test#oauth-0'), alg: 'EdDSA', use: 'sig' }]);
  });

  it.each([
    ['not JSON', '{', /JSON array/],
    ['not an array', '{}', /JSON array/],
    ['not an object', '[1]', /JWK object/],
    ['an RSA key', JSON.stringify([{ kty: 'RSA', kid: 'a' }]), /Ed25519/],
    ['a private key', JSON.stringify([{ ...retiredJwk('a'), d: 'x' }]), /private part/],
    ['a short x', JSON.stringify([{ ...retiredJwk('a'), x: 'AAAA' }]), /32 bytes/],
    ['no kid', JSON.stringify([{ ...retiredJwk('a'), kid: undefined }]), /kid is required/],
    ['a repeated kid', JSON.stringify([retiredJwk('a'), retiredJwk('a')]), /listed twice/],
    ['the current kid', JSON.stringify([retiredJwk('current')]), /listed twice/],
  ])('refuses previous keys that are %s', (_label, value, message) => {
    expect(() => parsePreviousOAuthKeys(value, 'current')).toThrow(message);
  });

  it('reads no previous keys from an empty value', () => {
    expect(parsePreviousOAuthKeys(undefined, 'k')).toEqual([]);
    expect(parsePreviousOAuthKeys('  ', 'k')).toEqual([]);
  });
});

describe('OAuth input rules', () => {
  it('reads redirect URIs: https or loopback http, no fragment or user info', () => {
    expect(readRedirectUri('https://app.example/cb?x=1')).toBe('https://app.example/cb?x=1');
    for (const host of ['127.0.0.1', '[::1]', 'localhost']) expect(readRedirectUri(`http://${host}:8080/cb`)).toBeDefined();
    for (const bad of ['http://app.example/cb', 'https://app.example/cb#f', 'https://u@app.example/cb', 'ftp://x/cb', 'nope', '', 7, `https://a.example/${'x'.repeat(2100)}`]) {
      expect(readRedirectUri(bad)).toBeUndefined();
    }
  });

  it('matches redirect URIs exactly, or a loopback URI on any port', () => {
    const registered = ['https://app.example/cb', 'http://127.0.0.1/cb?a=1'];
    expect(matchRedirectUri('https://app.example/cb', registered)).toBe(true);
    expect(matchRedirectUri('https://app.example/cb/', registered)).toBe(false);
    expect(matchRedirectUri('http://127.0.0.1:5555/cb?a=1', registered)).toBe(true);
    expect(matchRedirectUri('http://127.0.0.1:5555/cb', registered)).toBe(false);
    expect(matchRedirectUri('http://localhost:5555/cb?a=1', registered)).toBe(false);
    expect(matchRedirectUri('http://127.0.0.1:5555/cb?a=1#x', registered)).toBe(false);
    expect(matchRedirectUri('https://127.0.0.1:5555/cb?a=1', registered)).toBe(false);
    expect(matchRedirectUri('http://127.0.0.1:5555/cb?a=1', ['not a url'])).toBe(false);
  });

  it('canonicalizes resources', () => {
    expect(canonicalResource('https://MCP.Example.COM:443/')).toBe('https://mcp.example.com');
    expect(canonicalResource('https://mcp.example.com/mcp')).toBe('https://mcp.example.com/mcp');
    expect(canonicalResource('https://mcp.example.com:8443/mcp/')).toBe('https://mcp.example.com:8443/mcp/');
    expect(canonicalResource('http://127.0.0.1:3000/mcp')).toBe('http://127.0.0.1:3000/mcp');
    for (const bad of ['http://mcp.example.com', 'https://mcp.example.com/?', 'https://mcp.example.com/#', 'https://u:p@mcp.example.com', 'x', undefined]) {
      expect(canonicalResource(bad)).toBeUndefined();
    }
  });

  it('reads login URLs, keeping a query', () => {
    expect(readLoginUrl('https://shop.example/login?next=1')).toBe('https://shop.example/login?next=1');
    expect(readLoginUrl('http://localhost:4000/login')).toBe('http://localhost:4000/login');
    for (const bad of ['http://shop.example/login', 'https://shop.example/login#x', 'https://u@shop.example/login', 42]) expect(readLoginUrl(bad)).toBeUndefined();
  });

  it('reads scope tokens and scope parameters', () => {
    expect(isScopeToken('orders:read')).toBe(true);
    expect(isScopeToken('has space')).toBe(false);
    expect(isScopeToken('quote"d')).toBe(false);
    expect(isScopeToken('back\\slash')).toBe(false);
    expect(isScopeToken('')).toBe(false);
    expect(isScopeToken('x'.repeat(201))).toBe(false);
    expect(parseScopeParameter('a b a')).toEqual(['a', 'b']);
    expect(parseScopeParameter('a  b')).toBeUndefined();
  });

  it('shapes OAuth errors as RFC 6749 bodies', () => {
    const error = new OAuthError('invalid_grant', 'nope');
    expect(error.status).toBe(400);
    expect(error.body).toEqual({ error: 'invalid_grant', error_description: 'nope' });
    expect(new OAuthError('invalid_client', 'x', 401).status).toBe(401);
  });
});

describe('OAuth configuration', () => {
  const BASE = { HELIX_SIGNING_KEY: '11deb8f4b8f2e1c0a9d7c6b5a4938271605f4e3d2c1b0a998877665544332211', DATABASE_URL: 'postgresql://x:y@localhost:5432/z', NODE_ENV: 'test', HELIX_ADMIN_API_KEY: 'admin-key-for-tests-0123456789abcdef', DID_METHOD: 'key' };

  it('defaults', () => {
    const config = loadConfig(BASE);
    expect(config).toMatchObject({
      HELIX_OAUTH_ACCESS_TOKEN_TTL_SECONDS: 600,
      HELIX_OAUTH_REFRESH_TOKEN_TTL_DAYS: 30,
      HELIX_OAUTH_AUTHORIZATION_TTL_SECONDS: 600,
      HELIX_OAUTH_CODE_TTL_SECONDS: 60,
      HELIX_OAUTH_CLIENT_IDLE_DAYS: 90,
      HELIX_OAUTH_SWEEP_INTERVAL_SECONDS: 300,
      HELIX_OAUTH_DCR_ENABLED: true,
    });
    expect(config.HELIX_OAUTH_SIGNING_KEY).toBeUndefined();
  });

  it('reads "false" as false for DCR (unlike HOSTED_MODE)', () => {
    expect(loadConfig({ ...BASE, HELIX_OAUTH_DCR_ENABLED: 'false' }).HELIX_OAUTH_DCR_ENABLED).toBe(false);
    expect(() => loadConfig({ ...BASE, HELIX_OAUTH_DCR_ENABLED: 'yes' })).toThrow(/HELIX_OAUTH_DCR_ENABLED/);
  });

  it.each([
    ['HELIX_OAUTH_SIGNING_KEY', 'not-hex'],
    ['HELIX_OAUTH_SIGNER_DID', 'not-a-did'],
    ['HELIX_OAUTH_SIGNER_DID', 'did:web:x#frag'],
    ['HELIX_OAUTH_SIGNING_KID', 'has space'],
    ['HELIX_OAUTH_ACCESS_TOKEN_TTL_SECONDS', '59'],
    ['HELIX_OAUTH_ACCESS_TOKEN_TTL_SECONDS', '3601'],
    ['HELIX_OAUTH_CODE_TTL_SECONDS', '601'],
    ['HELIX_OAUTH_REFRESH_TOKEN_TTL_DAYS', '0'],
    ['HELIX_OAUTH_SWEEP_INTERVAL_SECONDS', '-1'],
    ['HELIX_OAUTH_SWEEP_INTERVAL_SECONDS', '86401'],
  ])('refuses %s=%s', (name, value) => {
    expect(() => loadConfig({ ...BASE, [name]: value })).toThrow(name);
  });
});
