// Copyright 2026 DgVerse LLP
// HOSTED_CONSOLE_BASE_URL: where links to the console point (email
// verification today). Defaults to the hosted console; a self-hosted install
// sets its own.
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../../../src/core/config/index.js';

const BASE = { HELIX_SIGNING_KEY: '11deb8f4b8f2e1c0a9d7c6b5a4938271605f4e3d2c1b0a998877665544332211', DATABASE_URL: 'postgresql://x:y@localhost:5432/z', NODE_ENV: 'test', HELIX_ADMIN_API_KEY: 'admin-key-for-tests-0123456789abcdef', DID_METHOD: 'key' };

describe('HOSTED_CONSOLE_BASE_URL', () => {
  it('defaults to the hosted console', () => {
    expect(loadConfig({ ...BASE }).HOSTED_CONSOLE_BASE_URL).toBe('https://app.helixid.dev');
  });

  it('keeps the console a self-hosted install sets', () => {
    expect(loadConfig({ ...BASE, HOSTED_CONSOLE_BASE_URL: 'https://console.example.com' }).HOSTED_CONSOLE_BASE_URL).toBe('https://console.example.com');
  });
});
