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
 * The consent page at `authorizationUrl` (KYA-OS story L3-H point 3): hosted
 * by Helix, branded as the service, showing exactly the grant the service
 * submitted (who, what, until when, and the grant itself), with Approve and
 * Decline. Server-rendered, no script; every value is HTML-escaped.
 */

import type { ConsentPage } from '../../services/consent/consent.service.js';

export function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** No script, no framing (clickjacking a consent click), forms only back to this origin. */
export const CONSENT_PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src https:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const STYLE = `
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: #f6f7f9; color: #1a1d21; }
  main { max-width: 560px; margin: 32px auto; padding: 0 16px; }
  .card { background: #fff; border: 1px solid #e3e6ea; border-radius: 12px; padding: 24px; }
  header { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
  header img { width: 40px; height: 40px; border-radius: 8px; }
  h1 { font-size: 20px; margin: 0; }
  ul { padding-left: 20px; }
  ul.scopes { list-style: none; padding-left: 0; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
  pre { white-space: pre-wrap; background: #f6f7f9; padding: 12px; border-radius: 8px; }
  .actions { display: flex; gap: 12px; margin-top: 20px; }
  button { font-size: 15px; padding: 10px 18px; border-radius: 8px; border: 1px solid #c9ced6; background: #fff; cursor: pointer; }
  button.approve { background: #1f6feb; color: #fff; border-color: #1f6feb; }
  fieldset { border: 1px solid #e3e6ea; border-radius: 8px; margin: 16px 0 0; padding: 12px 16px; }
  legend { font-weight: 600; padding: 0 4px; }
  label.choice { display: block; padding: 4px 0; }
  .muted { color: #5b636e; font-size: 13px; }
`;

function shell(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body><main><div class="card">${body}</div></main></body></html>`;
}

export function renderConsentPage(page: ConsentPage, actionBase: string): string {
  const { request } = page;
  const logo = request.display?.logoUrl;
  // Ticked to start with; the user unticks what the agent should not get. They belong to the Allow form.
  const scopes = request.grant.allowedAction
    .map(
      (scope) =>
        `<li><label class="choice"><input type="checkbox" name="scope" value="${escapeHtml(scope)}" form="consent-approve-form" checked data-testid="consent-scope-${escapeHtml(scope)}"> ` +
        `<code>${escapeHtml(scope)}</code></label></li>`,
    )
    .join('');
  // `form` ties each button to its own form, so the two sit side by side while the choices belong to Allow only.
  const form = (path: string, extra: string): string =>
    `<form method="post" id="consent-${path}-form" action="${escapeHtml(`${actionBase}/${path}`)}">` +
    `<input type="hidden" name="pageToken" value="${escapeHtml(page.pageToken)}">${extra}</form>`;
  const button = (path: string, label: string, cls: string): string =>
    `<button type="submit" form="consent-${path}-form" class="${cls}" data-testid="consent-${path}">${escapeHtml(label)}</button>`;
  // No choice is made for the user: the browser asks for one before Allow is sent (and the server refuses without).
  const durations = page.durations
    .map(
      (choice) =>
        `<label class="choice"><input type="radio" name="duration" value="${escapeHtml(choice.value)}" required data-testid="consent-duration-${escapeHtml(choice.value)}"> ` +
        `${escapeHtml(choice.label)}</label>`,
    )
    .join('');
  return shell(
    `${page.serviceName}: allow ${page.agentName}?`,
    `<header>${logo === undefined ? '' : `<img src="${escapeHtml(logo)}" alt="">`}<h1 data-testid="consent-title">${escapeHtml(page.serviceName)}</h1></header>` +
      `<p><strong data-testid="consent-agent">${escapeHtml(page.agentName)}</strong> asks to act for you at <strong>${escapeHtml(page.serviceName)}</strong> with:</p>` +
      `<ul class="scopes" data-testid="consent-scopes">${scopes}</ul>` +
      `<p>Untick anything you do not want to allow. ${escapeHtml(page.serviceName)} asks for this until <strong data-testid="consent-window">${escapeHtml(request.grant.validUntil)}</strong> at the latest. ` +
      `You choose how long; when that time ends you are asked again. You can withdraw it at any time, at ${escapeHtml(page.serviceName)} or by telling ${escapeHtml(page.agentName)}.</p>` +
      `<details><summary class="muted">What ${escapeHtml(page.serviceName)} asks for, in full</summary><pre data-testid="consent-grant">${escapeHtml(JSON.stringify(request.grant, null, 2))}</pre>` +
      `<p class="muted">Agent <code>${escapeHtml(request.agentDid)}</code><br>Service <code>${escapeHtml(request.serviceDid)}</code><br>Digest <code>${escapeHtml(request.grantDigest)}</code></p></details>` +
      `<p class="muted">Allowing signs a grant for what you left ticked, for as long as you chose, with a key Helix keeps for you at this service only; the service itself cannot sign for you.</p>` +
      form('approve', `<input type="hidden" name="grantDigest" value="${escapeHtml(request.grantDigest)}"><fieldset data-testid="consent-durations"><legend>Allow for</legend>${durations}</fieldset>`) +
      form('deny', '') +
      `<div class="actions">${button('approve', 'Allow', 'approve')}${button('deny', 'Decline', 'deny')}</div>`,
  );
}

/**
 * The page without a pass: only the service knows who its user is, so consent
 * starts there (it logs the user in and sends them back here).
 */
export function renderStartAtService(serviceName: string, returnUrl: string | null): string {
  const link = returnUrl === null ? '' : `<p><a href="${escapeHtml(returnUrl)}" data-testid="consent-start-link">Go to ${escapeHtml(serviceName)}</a></p>`;
  return shell(
    'Start at the service',
    `<h1 data-testid="consent-start-at-service">Start at ${escapeHtml(serviceName)}</h1>` +
      `<p>This page opens from ${escapeHtml(serviceName)}, after you sign in there. Go back to the agent or to ${escapeHtml(serviceName)} and follow its link again.</p>` +
      link,
  );
}

export function renderConsentOutcome(title: string, message: string, testId: string): string {
  return shell(title, `<h1 data-testid="${escapeHtml(testId)}">${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p>`);
}
