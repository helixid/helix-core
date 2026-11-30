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

import { FastifyPluginAsync } from 'fastify';
import { AdminAuthRequiredError, ErrorCode, HelixError, type DidResolver } from '../../core/index.js';
import { MemoryJtiStore, verifySignedRequest, type JtiStore } from '../../services/consent/signed-request.js';
import type { StatusListService } from '../../services/status-lists/status-list.service.js';

/** An agent claiming an entry on its own status list, for a delegation link it signs itself. */
export const STATUS_ENTRY_REQUEST_TYP = 'helix-status-entry+jwt';
/** An agent handing Helix the copy of a link it signed, once the entry is in it. */
export const LINK_COPY_REQUEST_TYP = 'helix-link-copy+jwt';

/** Lets an issuer claim an entry on its own list with a request it signs (no admin key). */
export interface SignedEntryClaims {
  resolveDid: DidResolver;
  /** `<API>`: the request names `<API>/v1/status-list/entries` as its audience. */
  apiBaseUrl: string;
  /** Whether `did` may keep a list here: an agent this deployment knows. Anyone else is refused, so a stranger cannot make lists. */
  mayClaim: (did: string) => Promise<boolean> | boolean;
  /** Keeps the copy of a link `signerDid` signed itself (`CredentialService.registerLink`). Omitted, `POST /links` answers 503. */
  storeLink?: ((link: unknown, signerDid: string, requestId: string) => Promise<{ id: string; stored: boolean }>) | undefined;
  jtis?: JtiStore | undefined;
  clock?: (() => number) | undefined;
}

export interface StatusListRouteOptions {
  statusLists: StatusListService;
  adminApiKey?: string | undefined;
  /** Omitted, only the admin key claims entries. */
  signedEntryClaims?: SignedEntryClaims | undefined;
}

/**
 * Public status lists (KYA-OS story L3-C): one W3C Bitstring Status List
 * v1.0 credential per issuer DID, signed by that issuer.
 *
 * - `GET /v1/status-list/:listId`: the signed list. `no-cache` with an ETag,
 *   so a verifier that refetches on a revocation signal is never handed a
 *   shared cache's copy from before the revocation; 503 while a self-custody
 *   issuer has not signed the current bits (fail closed).
 * - `GET /v1/status-list/:listId/unsigned`: the list as it stands, with a
 *   fresh window, for a self-custody issuer to sign.
 * - `PUT /v1/status-list/:listId`: the list its issuer signed; accepted only
 *   with the stored bits and a proof by that issuer's assertion key.
 * - `POST /v1/status-list` (admin): creates a list for a list id.
 * - `POST /v1/status-list/entries`: an entry on an issuer's own list, for a
 *   credential that issuer signs itself (a hand-off link an agent signs in
 *   its SDK): the issuer puts the entry in the credential. Either
 *   `{request}`, a JWS the issuer signs (typ `helix-status-entry+jwt`; the
 *   entry is on the signer's own list, never another's), or `{issuer}` with
 *   the admin key. An issuer that holds its own key signs the list too
 *   (the two routes above); Helix signs it for a key it holds.
 * - `POST /v1/status-list/links` `{request}`: the copy of a link an agent
 *   signed itself, in a JWS it signs (typ `helix-link-copy+jwt`, claim
 *   `link`). The entry has to be in a link before it is signed, so the SDK
 *   claims the entry, signs, and sends the copy here straight after. Helix
 *   checks the link and keeps it, like every credential it signs itself.
 */
const statusListRoutes: FastifyPluginAsync<StatusListRouteOptions> = async (fastify, options) => {
  const { statusLists, adminApiKey, signedEntryClaims } = options;
  const jtis = signedEntryClaims?.jtis ?? new MemoryJtiStore(signedEntryClaims?.clock);

  function requireAdmin(request: { headers: Record<string, string | string[] | undefined> }): void {
    const submitted = request.headers['x-admin-api-key'];
    const submittedKey = Array.isArray(submitted) ? submitted[0] : submitted;
    if (!adminApiKey || submittedKey !== adminApiKey) {
      throw new AdminAuthRequiredError();
    }
  }

  fastify.get('/:listId', async (request, reply) => {
    const { listId } = request.params as { listId: string };
    const list = await statusLists.getSigned(listId);
    const etag = `"${list.proof.proofValue.slice(1, 33)}"`;
    if (request.headers['if-none-match'] === etag) return reply.code(304).header('ETag', etag).send();
    return reply
      .header('Cache-Control', 'no-cache')
      .header('ETag', etag)
      .header('Content-Type', 'application/vc+json; charset=utf-8')
      .send(list);
  });

  fastify.get('/:listId/unsigned', async (request, reply) => {
    const { listId } = request.params as { listId: string };
    return reply.header('Cache-Control', 'no-store').send(await statusLists.publisher.unsignedList(listId));
  });

  fastify.put('/:listId', async (request, reply) => {
    const { listId } = request.params as { listId: string };
    return reply.code(200).send(await statusLists.publisher.submitSigned(listId, request.body));
  });

  fastify.post(
    '/entries',
    {
      schema: {
        body: {
          type: 'object',
          properties: { issuer: { type: 'string', pattern: '^did:' }, request: { type: 'string', minLength: 1, maxLength: 8192 } },
          oneOf: [{ required: ['issuer'] }, { required: ['request'] }],
          additionalProperties: false,
        },
      },
    },
    async (request, reply) => {
      const body = request.body as { issuer?: string; request?: string };
      if (body.request === undefined || signedEntryClaims === undefined) {
        requireAdmin(request);
        if (body.issuer === undefined) throw new HelixError(ErrorCode.VALIDATION_ERROR, 'issuer is required', 400);
        return reply.code(201).send(await statusLists.statusEntryFor(body.issuer));
      }
      const claims = await verifySignedRequest(body.request, {
        typ: STATUS_ENTRY_REQUEST_TYP,
        audience: `${signedEntryClaims.apiBaseUrl}/v1/status-list/entries`,
        resolveDid: signedEntryClaims.resolveDid,
        jtis,
        clock: signedEntryClaims.clock,
      });
      if (!(await signedEntryClaims.mayClaim(claims.iss))) {
        throw new HelixError(ErrorCode.REVOCATION_FORBIDDEN, `${claims.iss} is not an agent known to this deployment`, 403);
      }
      return reply.code(201).send(await statusLists.statusEntryFor(claims.iss));
    },
  );

  fastify.post(
    '/links',
    { schema: { body: { type: 'object', required: ['request'], properties: { request: { type: 'string', minLength: 1, maxLength: 32768 } }, additionalProperties: false } } },
    async (request, reply) => {
      if (signedEntryClaims?.storeLink === undefined) {
        throw new HelixError(ErrorCode.VALIDATION_ERROR, 'This deployment does not keep copies of links signed elsewhere', 503);
      }
      const claims = await verifySignedRequest((request.body as { request: string }).request, {
        typ: LINK_COPY_REQUEST_TYP,
        audience: `${signedEntryClaims.apiBaseUrl}/v1/status-list/links`,
        resolveDid: signedEntryClaims.resolveDid,
        jtis,
        clock: signedEntryClaims.clock,
      });
      const kept = await signedEntryClaims.storeLink(claims['link'], claims.iss, request.id);
      return reply.code(kept.stored ? 201 : 200).send(kept);
    },
  );

  fastify.post('', async (request, reply) => {
    requireAdmin(request);
    const body = (request.body as { listId?: string } | undefined) ?? {};
    const listId = body.listId ?? statusLists.publisher.listIdFor(statusLists.publisher.helixIssuerDid);
    await statusLists.publisher.ensureList(listId);
    return reply.code(201).send(await statusLists.getSigned(listId));
  });
};

export default statusListRoutes;
