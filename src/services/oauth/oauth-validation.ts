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
 * The OAuth authorization server's errors and input rules: RFC 6749 / 7591 /
 * 8707 error codes, redirect URIs (RFC 8252 loopback), canonical resource
 * URLs, and scope tokens.
 */

/** RFC 6749 §4.1.2.1 / §5.2, RFC 7009, RFC 7591 §3.2.2 and RFC 8707 error codes. */
export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'unsupported_response_type'
  | 'unsupported_token_type'
  | 'invalid_scope'
  | 'invalid_target'
  | 'access_denied'
  | 'server_error'
  | 'invalid_redirect_uri'
  | 'invalid_client_metadata'
  | 'unapproved_software_statement';

/** An OAuth protocol error, answered as `{error, error_description}` JSON with `status`. */
export class OAuthError extends Error {
  readonly error: OAuthErrorCode;
  readonly status: number;

  constructor(error: OAuthErrorCode, description: string, status = 400) {
    super(description);
    this.name = 'OAuthError';
    this.error = error;
    this.status = status;
  }

  get body(): { error: OAuthErrorCode; error_description: string } {
    return { error: this.error, error_description: this.message };
  }
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);

export const MAX_REDIRECT_URIS = 5;
export const MAX_URL_LENGTH = 2048;

function parseUrl(value: unknown): URL | undefined {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_URL_LENGTH) return undefined;
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

/** https, or http on a loopback host (RFC 8252 §7.3; also lets local development run without TLS). */
function isSecureOrLoopback(url: URL): boolean {
  return url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
}

/**
 * A redirect URI a client may register: absolute, https or loopback http, no
 * fragment, no user info. Private-use schemes (native apps) are refused for now.
 */
export function readRedirectUri(value: unknown): string | undefined {
  const url = parseUrl(value);
  if (url === undefined || !isSecureOrLoopback(url)) return undefined;
  if (url.hash !== '' || (value as string).includes('#') || url.username !== '' || url.password !== '') return undefined;
  return value as string;
}

/**
 * Whether `requested` is one of the `registered` redirect URIs: exactly, or
 * for a loopback http URI on any port (RFC 8252 §7.3: a native app's port is
 * chosen at run time).
 */
export function matchRedirectUri(requested: string, registered: readonly string[]): boolean {
  if (registered.includes(requested)) return true;
  const asked = parseUrl(requested);
  if (asked === undefined || asked.protocol !== 'http:' || !LOOPBACK_HOSTS.has(asked.hostname) || requested.includes('#')) return false;
  return registered.some((candidate) => {
    const known = parseUrl(candidate);
    if (known === undefined || known.protocol !== 'http:' || known.hostname !== asked.hostname) return false;
    return known.pathname === asked.pathname && known.search === asked.search;
  });
}

/**
 * The canonical form of an RFC 8707 resource (the MCP server's URL): https or
 * loopback http, no fragment, query or user info, lower-case scheme and host,
 * default port dropped, and no trailing slash on an empty path. Undefined
 * when `value` is not such a URL.
 */
export function canonicalResource(value: unknown): string | undefined {
  const url = parseUrl(value);
  if (url === undefined || !isSecureOrLoopback(url)) return undefined;
  if ((value as string).includes('#') || url.search !== '' || (value as string).includes('?')) return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  return `${url.protocol}//${url.host}${url.pathname === '/' ? '' : url.pathname}`;
}

/** A provider's login page: https or loopback http, no fragment; a query is kept. */
export function readLoginUrl(value: unknown): string | undefined {
  const url = parseUrl(value);
  if (url === undefined || !isSecureOrLoopback(url) || (value as string).includes('#')) return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  return url.toString();
}

/** RFC 6749 §3.3 scope-token characters, at most 200 of them. */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]{1,200}$/;

export function isScopeToken(value: unknown): value is string {
  return typeof value === 'string' && SCOPE_TOKEN.test(value);
}

/** A space-separated `scope` parameter as distinct tokens, in order; undefined when malformed. */
export function parseScopeParameter(value: string): string[] | undefined {
  const tokens = value.split(' ');
  if (tokens.some((token) => !isScopeToken(token))) return undefined;
  return [...new Set(tokens)];
}
