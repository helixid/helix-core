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
 * The OAuth authorization server for MCP clients (`OAuthService`), at the
 * root, beside the consent routes it hands the browser to:
 *
 * - `GET /.well-known/oauth-authorization-server`: RFC 8414 metadata.
 * - `GET /oauth/jwks.json`: the token-signing keys.
 * - `POST /oauth/register`: RFC 7591 registration (only while enabled).
 * - `GET /oauth/authorize`: the authorization request; sets the browser
 *   cookie `helix_oauth_<id>` and sends the browser to the provider's login.
 * - `GET /oauth/authorize/login?assertion=`: back from the provider's login;
 *   on to the Helix consent page, or straight back to the client.
 * - `GET /oauth/authorize/consented?authorization=`: back from the consent
 *   page; to the client with a code or an error, by a page that forwards
 *   (meta refresh), since the consent page's `form-action 'self'` holds a
 *   redirect to another origin.
 * - `POST /oauth/token`, `POST /oauth/revoke`: form posts, client
 *   authentication by Basic (`client_secret_basic`) or `client_id` alone (a
 *   public client).
 * - `POST /oauth/introspect`: for services, authenticated by the host's
 *   `authorizeIntrospection` hook (none: refused).
 * - `GET/POST /v1/oauth/resources`, `GET/PATCH/DELETE
 *   /v1/oauth/resources/:id`, `GET /v1/oauth/resources/:id/bindings`,
 *   `DELETE /v1/oauth/bindings/:id`: a service's MCP server registrations
 *   and its connected agents, behind `authorize` (default: the admin key).
 *
 * Discovery, registration and the token, revocation and introspection
 * endpoints answer any origin (`Access-Control-Allow-Origin: *`, no
 * credentials): browser-based MCP clients call them directly. The browser
 * endpoints are top-level navigations and need no CORS.
 */

import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { AdminAuthRequiredError, ValidationError } from '../../core/index.js';
import type { OAuthAgentBindingRow, OAuthResourceRow } from '../../repositories/oauth.repository.js';
import { CONSENT_PAGE_COOKIE, type ConsentService } from '../../services/consent/consent.service.js';
import { OAuthError } from '../../services/oauth/oauth-validation.js';
import { oauthBrowserCookieName, type OAuthBrowserOutcome, type OAuthClientCredentials, type OAuthService } from '../../services/oauth/oauth.service.js';
import { CONSENT_PAGE_CSP, renderConsentOutcome, renderReturnToApp } from '../consent/page.js';

/** What a management request is about to do, for `authorize`. */
export type OAuthRouteAction =
  | { action: 'listResources'; serviceDid: string }
  | { action: 'createResource'; serviceDid: string }
  | { action: 'readResource' | 'updateResource' | 'revokeResource' | 'listBindings'; serviceDid: string; resourceId: string }
  | { action: 'revokeBinding'; serviceDid: string; bindingId: string };

export interface OAuthRouteOptions {
  oauth: OAuthService;
  /** Opens the consent page for the requests the authorization server makes. */
  consent: Pick<ConsentService, 'startHostedPage'>;
  /** The admin key the default `authorize` checks. */
  adminApiKey?: string | undefined;
  /** Throws when the caller may not manage `action.serviceDid`'s registrations. Default: `x-admin-api-key` must equal `adminApiKey`. */
  authorize?: ((request: FastifyRequest, action: OAuthRouteAction) => Promise<void> | void) | undefined;
  /** The DID of the service calling `/oauth/introspect`, or a throw to refuse. Default: every caller is refused. */
  authorizeIntrospection?: ((request: FastifyRequest) => Promise<string> | string) | undefined;
  /** Mark the browser cookies `Secure` (default false; set it when the API is served over https). */
  secureCookie?: boolean | undefined;
  /** Answer CORS for the endpoints MCP clients call from a browser (default true). */
  cors?: boolean | undefined;
}

/** Every cookie of a Cookie header, by name (the first of a repeated name). */
export function readCookies(header: string | string[] | undefined): Record<string, string | undefined> {
  const cookies: Record<string, string | undefined> = {};
  const raw = Array.isArray(header) ? header.join(';') : header;
  if (raw === undefined) return cookies;
  for (const part of raw.split(';')) {
    const at = part.indexOf('=');
    if (at === -1) continue;
    const name = part.slice(0, at).trim();
    if (name === '' || Object.hasOwn(cookies, name)) continue;
    try {
      cookies[name] = decodeURIComponent(part.slice(at + 1).trim());
    } catch {
      cookies[name] = undefined;
    }
  }
  return cookies;
}

const formDecode = (value: string): string => decodeURIComponent(value.replace(/\+/g, ' '));

/**
 * How the client authenticated: HTTP Basic (RFC 6749 §2.3.1, each part
 * form-encoded) or, for a public client, `client_id` in the form. A secret in
 * the form (`client_secret_post`) is not supported.
 */
export function readClientCredentials(authorization: string | undefined, form: Record<string, unknown>): OAuthClientCredentials {
  const refuse = (description: string): never => {
    throw new OAuthError('invalid_client', description, 401);
  };
  const formId = form['client_id'];
  if (form['client_secret'] !== undefined) refuse('client_secret_post is not supported: send the secret with HTTP Basic');
  if (authorization !== undefined && /^basic /i.test(authorization)) {
    const decoded = Buffer.from(authorization.slice(6).trim(), 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    if (colon <= 0) return refuse('Malformed Basic credentials');
    let clientId: string;
    let clientSecret: string;
    try {
      clientId = formDecode(decoded.slice(0, colon));
      clientSecret = formDecode(decoded.slice(colon + 1));
    } catch {
      return refuse('Malformed Basic credentials');
    }
    if (formId !== undefined && formId !== clientId) refuse('client_id differs from the Basic credentials');
    return { clientId, clientSecret, method: 'client_secret_basic' };
  }
  if (typeof formId !== 'string' || formId.length === 0) return refuse('Client authentication is required: client_id, or HTTP Basic');
  return { clientId: formId, method: 'none' };
}

function pageHeaders(reply: FastifyReply): FastifyReply {
  return reply
    .header('content-type', 'text/html; charset=utf-8')
    .header('content-security-policy', CONSENT_PAGE_CSP)
    .header('x-frame-options', 'DENY')
    .header('referrer-policy', 'no-referrer')
    .header('cache-control', 'no-store');
}

const resourceView = (row: OAuthResourceRow): Record<string, unknown> => ({
  id: row.id,
  resource: row.resource,
  serviceDid: row.serviceDid,
  loginUrl: row.loginUrl,
  displayName: row.displayName,
  logoUrl: row.logoUrl,
  scopes: row.scopes,
  defaultScopes: row.defaultScopes,
  registrationPolicy: row.registrationPolicy,
  allowedClientIds: row.allowedClientIds,
  grantWindowSeconds: row.grantWindowSeconds,
  createdAt: row.createdAt.toISOString(),
  updatedAt: row.updatedAt.toISOString(),
  revokedAt: row.revokedAt?.toISOString() ?? null,
});

const bindingView = (row: OAuthAgentBindingRow): Record<string, unknown> => ({
  id: row.id,
  clientId: row.clientId,
  serviceDid: row.serviceDid,
  agentDid: row.agentDid,
  createdAt: row.createdAt.toISOString(),
});

const oauthAuthorizationServerRoutes: FastifyPluginAsync<OAuthRouteOptions> = async (fastify, options) => {
  const { oauth } = options;
  const secure = options.secureCookie ?? false;
  const cors = options.cors ?? true;

  // Token, revocation and introspection requests are form posts; parsed here only (this plugin's scope).
  if (!fastify.hasContentTypeParser('application/x-www-form-urlencoded')) {
    fastify.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string', bodyLimit: 16384 }, (_request, body, done) => {
      // A field sent more than once is kept as a list, so the service can refuse it (RFC 6749 §3.2).
      const form: Record<string, string | string[]> = {};
      for (const [name, value] of new URLSearchParams(String(body))) {
        const seen = form[name];
        form[name] = seen === undefined ? value : [...(Array.isArray(seen) ? seen : [seen]), value];
      }
      done(null, form);
    });
  }

  const open = (reply: FastifyReply): FastifyReply => (cors ? reply.header('access-control-allow-origin', '*') : reply);
  const noStore = (reply: FastifyReply): FastifyReply => reply.header('cache-control', 'no-store').header('pragma', 'no-cache');
  const oauthFailure = (reply: FastifyReply, error: unknown, basic = false): FastifyReply => {
    if (!(error instanceof OAuthError)) throw error;
    if (error.status === 401 && basic) reply.header('www-authenticate', 'Basic realm="helix-oauth"');
    return noStore(open(reply)).code(error.status).send(error.body);
  };
  const formOf = (request: FastifyRequest): Record<string, unknown> => {
    const isForm = String(request.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded');
    if (!isForm) throw new OAuthError('invalid_request', 'The request must be application/x-www-form-urlencoded');
    return (request.body ?? {}) as Record<string, unknown>;
  };
  const authorizationHeader = (request: FastifyRequest): string | undefined => {
    const header = request.headers.authorization;
    return Array.isArray(header) ? header[0] : header;
  };

  if (cors) {
    for (const path of ['/oauth/register', '/oauth/token', '/oauth/revoke', '/oauth/introspect']) {
      fastify.options(path, async (_request, reply) =>
        reply
          .code(204)
          .header('access-control-allow-origin', '*')
          .header('access-control-allow-methods', 'POST, OPTIONS')
          .header('access-control-allow-headers', 'authorization, content-type, mcp-protocol-version')
          .header('access-control-max-age', '600')
          .send(),
      );
    }
  }

  // ------------------------------------------------------------ discovery

  fastify.get('/.well-known/oauth-authorization-server', async (_request, reply) => open(reply).header('cache-control', 'public, max-age=300').send(oauth.metadata()));

  fastify.get('/oauth/jwks.json', async (_request, reply) => open(reply).header('cache-control', 'public, max-age=300').send(oauth.jwks()));

  // ------------------------------------------------------------ registration

  if (oauth.registrationEnabled) {
    fastify.post('/oauth/register', async (request, reply) => {
      try {
        return noStore(open(reply)).code(201).send(await oauth.registerClient(request.body, request.id));
      } catch (error) {
        return oauthFailure(reply, error);
      }
    });
  }

  // ------------------------------------------------------------ browser endpoints

  const errorPage = (reply: FastifyReply, outcome: Extract<OAuthBrowserOutcome, { kind: 'error' }>): FastifyReply =>
    pageHeaders(reply).code(outcome.status).send(renderConsentOutcome('Sign-in could not continue', outcome.description, `oauth-error-${outcome.error}`));
  const forgetBrowser = (reply: FastifyReply, authorizationId: string): FastifyReply =>
    reply.header('set-cookie', `${oauthBrowserCookieName(authorizationId)}=; Path=/oauth/authorize; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`);
  /** `afterConsentForm`: the browser comes from the consent page's form post, so it is forwarded by a page, not redirected (renderReturnToApp). */
  const answer = async (reply: FastifyReply, outcome: OAuthBrowserOutcome, authorizationId: string | undefined, afterConsentForm = false): Promise<FastifyReply> => {
    if (outcome.kind === 'error') return errorPage(reply, outcome);
    if (outcome.kind === 'redirect') {
      if (authorizationId !== undefined) forgetBrowser(reply, authorizationId);
      if (afterConsentForm) return pageHeaders(reply).code(200).send(renderReturnToApp(outcome.url));
      return reply.header('cache-control', 'no-store').header('referrer-policy', 'no-referrer').redirect(outcome.url, 303);
    }
    // On to the consent page: its session starts here, as a consent pass would start it.
    const started = await options.consent.startHostedPage(outcome.consentRequestId);
    const path = `/consent/${encodeURIComponent(outcome.consentRequestId)}`;
    return reply
      .header('set-cookie', `${CONSENT_PAGE_COOKIE}=${encodeURIComponent(started.pageToken)}; Path=${path}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`)
      .header('cache-control', 'no-store')
      .header('referrer-policy', 'no-referrer')
      .redirect(path, 303);
  };

  fastify.get('/oauth/authorize', async (request, reply) => {
    const outcome = await oauth.authorize((request.query ?? {}) as Record<string, unknown>, request.id);
    if (outcome.kind !== 'login') return answer(reply, outcome, undefined);
    const maxAge = Math.max(1, Math.floor((outcome.expiresAt.getTime() - Date.now()) / 1000));
    return reply
      .header('set-cookie', `${outcome.cookieName}=${encodeURIComponent(outcome.browserToken)}; Path=/oauth/authorize; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`)
      .header('cache-control', 'no-store')
      .header('referrer-policy', 'no-referrer')
      .redirect(outcome.url, 303);
  });

  fastify.get('/oauth/authorize/login', async (request, reply) => {
    const { assertion } = (request.query ?? {}) as { assertion?: unknown };
    const outcome = await oauth.completeLogin({ assertion, cookies: readCookies(request.headers.cookie) }, request.id);
    return answer(reply, outcome, outcome.kind === 'consent' ? undefined : authorizationIdOf(assertion));
  });

  fastify.get('/oauth/authorize/consented', async (request, reply) => {
    const { authorization } = (request.query ?? {}) as { authorization?: unknown };
    const outcome = await oauth.completeConsent({ authorizationId: authorization, cookies: readCookies(request.headers.cookie) }, request.id);
    return answer(reply, outcome, typeof authorization === 'string' ? authorization : undefined, true);
  });

  // ------------------------------------------------------------ token, revocation, introspection

  fastify.post('/oauth/token', async (request, reply) => {
    const basic = /^basic /i.test(authorizationHeader(request) ?? '');
    try {
      const form = formOf(request);
      return noStore(open(reply)).send(await oauth.token(form, readClientCredentials(authorizationHeader(request), form), request.id));
    } catch (error) {
      return oauthFailure(reply, error, basic);
    }
  });

  fastify.post('/oauth/revoke', async (request, reply) => {
    const basic = /^basic /i.test(authorizationHeader(request) ?? '');
    try {
      const form = formOf(request);
      await oauth.revoke(form, readClientCredentials(authorizationHeader(request), form), request.id);
      return noStore(open(reply)).code(200).send();
    } catch (error) {
      return oauthFailure(reply, error, basic);
    }
  });

  fastify.post('/oauth/introspect', async (request, reply) => {
    try {
      const form = formOf(request);
      let serviceDid: string;
      try {
        if (options.authorizeIntrospection === undefined) throw new Error('introspection is not enabled');
        serviceDid = await options.authorizeIntrospection(request);
      } catch {
        throw new OAuthError('invalid_client', 'Introspection needs the calling service’s credentials', 401);
      }
      return noStore(open(reply)).send(await oauth.introspect(form, serviceDid));
    } catch (error) {
      return oauthFailure(reply, error, true);
    }
  });

  // ------------------------------------------------------------ management

  const requireAdmin = (request: FastifyRequest): void => {
    const submitted = request.headers['x-admin-api-key'];
    const key = Array.isArray(submitted) ? submitted[0] : submitted;
    if (!options.adminApiKey || key !== options.adminApiKey) throw new AdminAuthRequiredError();
  };
  // Without a hook the admin key is checked before anything is read; a host's hook is asked once the target is known.
  const adminFirst = (request: FastifyRequest): void => {
    if (options.authorize === undefined) requireAdmin(request);
  };
  const gate = async (request: FastifyRequest, action: OAuthRouteAction): Promise<void> => {
    if (options.authorize !== undefined) await options.authorize(request, action);
  };
  const serviceDidOf = (value: unknown): string => {
    if (typeof value !== 'string' || !value.startsWith('did:')) throw new ValidationError('serviceDid must be the service DID');
    return value;
  };

  fastify.get('/v1/oauth/resources', async (request, reply) => {
    adminFirst(request);
    const serviceDid = serviceDidOf(((request.query ?? {}) as Record<string, unknown>)['serviceDid']);
    await gate(request, { action: 'listResources', serviceDid });
    return reply.header('cache-control', 'no-store').send({ resources: (await oauth.listResources(serviceDid)).map(resourceView) });
  });

  fastify.post('/v1/oauth/resources', async (request, reply) => {
    adminFirst(request);
    const body = (request.body ?? {}) as Record<string, unknown>;
    const serviceDid = serviceDidOf(body['serviceDid']);
    await gate(request, { action: 'createResource', serviceDid });
    const registration = { ...body };
    delete registration['serviceDid'];
    return reply.code(201).send(resourceView(await oauth.createResource(serviceDid, registration, request.id)));
  });

  fastify.get('/v1/oauth/resources/:id', async (request, reply) => {
    adminFirst(request);
    const resource = await oauth.getResource((request.params as { id: string }).id);
    await gate(request, { action: 'readResource', serviceDid: resource.serviceDid, resourceId: resource.id });
    return reply.header('cache-control', 'no-store').send(resourceView(resource));
  });

  fastify.patch('/v1/oauth/resources/:id', async (request, reply) => {
    adminFirst(request);
    const resource = await oauth.getResource((request.params as { id: string }).id);
    await gate(request, { action: 'updateResource', serviceDid: resource.serviceDid, resourceId: resource.id });
    return reply.send(resourceView(await oauth.updateResource(resource.id, request.body, request.id)));
  });

  fastify.delete('/v1/oauth/resources/:id', async (request, reply) => {
    adminFirst(request);
    const resource = await oauth.getResource((request.params as { id: string }).id);
    await gate(request, { action: 'revokeResource', serviceDid: resource.serviceDid, resourceId: resource.id });
    await oauth.revokeResource(resource.id, request.id);
    return reply.code(204).send();
  });

  fastify.get('/v1/oauth/resources/:id/bindings', async (request, reply) => {
    adminFirst(request);
    const resource = await oauth.getResource((request.params as { id: string }).id);
    await gate(request, { action: 'listBindings', serviceDid: resource.serviceDid, resourceId: resource.id });
    return reply.header('cache-control', 'no-store').send({ bindings: (await oauth.listBindings(resource.serviceDid)).map(bindingView) });
  });

  fastify.delete('/v1/oauth/bindings/:id', async (request, reply) => {
    adminFirst(request);
    const binding = await oauth.getBinding((request.params as { id: string }).id);
    await gate(request, { action: 'revokeBinding', serviceDid: binding.serviceDid, bindingId: binding.id });
    await oauth.revokeBinding(binding.id, request.id);
    return reply.code(204).send();
  });
};

/** The authorization id a login assertion names (unverified: only to clear that request's cookie). */
function authorizationIdOf(assertion: unknown): string | undefined {
  if (typeof assertion !== 'string') return undefined;
  try {
    const claims = JSON.parse(Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<string, unknown>;
    const id = claims['authorizationId'];
    return typeof id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(id) ? id : undefined;
  } catch {
    return undefined;
  }
}

export default oauthAuthorizationServerRoutes;
