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
 *
 * The look follows the console (teal on navy, light and dark). The policy
 * below allows no script, no web font and no image but the service's own
 * logo, so the switches, the duration cards and the icons are plain CSS and
 * inline SVG.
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

/** The console's tokens (helix-console src/styles.css), light first, dark when the browser asks for it. */
const STYLE = `
  :root {
    color-scheme: light dark;
    --bg: #f4f6f8; --surface: #ffffff; --surface-2: #f1f4f7; --surface-3: #d5dce4;
    --hairline: rgba(11, 18, 32, 0.09); --hairline-strong: rgba(11, 18, 32, 0.16);
    --ink: #0b1220; --ink-muted: #5b6b7a; --ink-faint: #7b8794;
    --accent: #0fb5ae; --accent-strong: #0a7c77; --accent-hover: #0e9c96; --accent-soft: #e6f8f6;
    --accent-glow: rgba(15, 181, 174, 0.18); --accent-ink: #06201e;
    --success: #0e7a41; --success-soft: #e7f5ec; --danger: #b3271b; --danger-soft: #fdece9;
    --code-bg: #f1f4f7; --switch-on: #0a7c77; --knob: #ffffff;
    --shadow: 0 1px 2px rgba(11, 18, 32, 0.05), 0 12px 32px rgba(11, 18, 32, 0.08);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b1220; --surface: #111a2b; --surface-2: #17223a; --surface-3: #2a3855;
      --hairline: rgba(255, 255, 255, 0.07); --hairline-strong: rgba(255, 255, 255, 0.14);
      --ink: #f5f7fa; --ink-muted: #aeb8c4; --ink-faint: #6f7d8f;
      --accent: #2dd4bf; --accent-strong: #2dd4bf; --accent-hover: #5ee2d1; --accent-soft: rgba(45, 212, 191, 0.12);
      --accent-glow: rgba(45, 212, 191, 0.35);
      --success: #34d374; --success-soft: rgba(52, 211, 116, 0.12); --danger: #f0564a; --danger-soft: rgba(240, 86, 74, 0.12);
      --code-bg: #0a0f1c; --switch-on: #2dd4bf; --knob: #0b1220;
      --shadow: 0 1px 0 rgba(255, 255, 255, 0.03) inset, 0 16px 40px rgba(0, 0, 0, 0.4);
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; font-family: ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif; font-size: 15px; line-height: 1.5;
    color: var(--ink); background: radial-gradient(900px 360px at 50% -120px, var(--accent-glow), transparent 70%) no-repeat, var(--bg); -webkit-font-smoothing: antialiased; }
  main { max-width: 520px; margin: 0 auto; padding: 28px 16px 40px; }
  .brand { display: flex; align-items: center; justify-content: space-between; margin: 0 4px 16px; color: var(--ink-muted); font-size: 12.5px; }
  .brand-mark { display: inline-flex; align-items: center; gap: 8px; color: var(--ink); font-weight: 700; letter-spacing: 0.16em; font-size: 13px; }
  .brand-mark svg { width: 26px; height: 26px; }
  .brand-mark .cable { stroke: var(--accent); } .brand-mark .strand { stroke: var(--ink); }
  .secure { display: inline-flex; align-items: center; gap: 6px; }
  .secure svg { width: 14px; height: 14px; }
  .card { background: var(--surface); border: 1px solid var(--hairline); border-radius: 16px; padding: 28px; box-shadow: var(--shadow); }
  header { text-align: center; margin-bottom: 20px; }
  .parties { display: flex; align-items: center; justify-content: center; gap: 12px; margin-bottom: 16px; }
  .party { width: 52px; height: 52px; border-radius: 14px; display: grid; place-items: center; border: 1px solid var(--hairline-strong); background: var(--surface-2);
    color: var(--ink); font-weight: 700; font-size: 20px; text-transform: uppercase; overflow: hidden; }
  .party.agent { background: var(--accent-soft); border-color: transparent; color: var(--accent-strong); }
  .party svg { width: 26px; height: 26px; }
  header img { width: 100%; height: 100%; object-fit: cover; }
  .link { width: 44px; height: 2px; border-radius: 2px; background: repeating-linear-gradient(90deg, var(--hairline-strong) 0 4px, transparent 4px 8px); }
  h1 { font-size: 22px; line-height: 1.25; margin: 0 0 6px; letter-spacing: -0.01em; overflow-wrap: anywhere; }
  header p { margin: 0; color: var(--ink-muted); }
  header p strong { color: var(--ink); }
  h2, legend { font-size: 12px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-faint); margin: 0 0 8px; padding: 0; }
  p { margin: 0 0 12px; }
  .muted { color: var(--ink-muted); font-size: 13px; }
  a { color: var(--accent-strong); font-weight: 600; }
  code, pre { font-family: ui-monospace, 'JetBrains Mono', SFMono-Regular, Menlo, monospace; font-size: 12.5px; word-break: break-all; }

  ul.scopes { list-style: none; margin: 0 0 8px; padding: 0; border: 1px solid var(--hairline-strong); border-radius: 12px; overflow: hidden; }
  ul.scopes li + li { border-top: 1px solid var(--hairline); }
  label.choice { display: flex; align-items: center; gap: 12px; padding: 12px 14px; cursor: pointer; }
  label.choice:hover { background: var(--surface-2); }
  label.choice code { order: 1; margin-right: auto; padding: 3px 9px; border-radius: 999px; background: var(--accent-soft); color: var(--accent-strong); font-weight: 600; }
  label.choice .state { order: 2; font-size: 12.5px; color: var(--ink-muted); white-space: nowrap; }
  label.choice input { order: 3; flex: none; appearance: none; -webkit-appearance: none; margin: 0; width: 38px; height: 22px; border-radius: 999px; cursor: pointer;
    background: var(--surface-3) radial-gradient(circle at 11px 11px, var(--knob) 0 8px, transparent 8.5px) no-repeat 0 0; transition: background-position 0.15s ease, background-color 0.15s ease; }
  label.choice input:checked { background-color: var(--switch-on); background-position: 16px 0; }
  label.choice input:checked ~ .off, label.choice input:not(:checked) ~ .on { display: none; }
  label.choice input:not(:checked) ~ code { background: var(--surface-2); color: var(--ink-faint); text-decoration: line-through; }
  input:focus-visible, button:focus-visible, summary:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  fieldset { border: 0; margin: 20px 0 0; padding: 0; min-width: 0; }
  .durations { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 8px; margin-bottom: 8px; }
  label.duration { position: relative; display: block; padding: 11px 38px 11px 14px; border: 1px solid var(--hairline-strong); border-radius: 12px; cursor: pointer; background: var(--surface); }
  label.duration:hover { border-color: var(--accent); }
  label.duration input { position: absolute; inset: 0; width: 100%; height: 100%; margin: 0; opacity: 0; cursor: pointer; }
  label.duration b { display: block; font-weight: 600; }
  label.duration small { display: block; margin-right: -24px; font-size: 12px; color: var(--ink-muted); }
  label.duration .dot { position: absolute; top: 14px; right: 13px; width: 16px; height: 16px; border-radius: 50%; border: 1.5px solid var(--hairline-strong); }
  label.duration:has(input:checked) { border-color: var(--accent-strong); background: var(--accent-soft); box-shadow: 0 0 0 1px var(--accent-strong); }
  label.duration input:checked ~ .dot { border-color: var(--accent-strong); background: radial-gradient(circle, var(--accent-strong) 0 4px, transparent 4.5px); }
  label.duration:has(input:focus-visible) { outline: 2px solid var(--accent); outline-offset: 2px; }

  .note { display: flex; gap: 10px; margin: 20px 0 0; padding: 12px 14px; border-radius: 12px; background: var(--surface-2); color: var(--ink-muted); font-size: 13px; }
  .note svg { flex: none; width: 16px; height: 16px; margin-top: 2px; color: var(--accent-strong); }
  .actions { display: flex; gap: 10px; margin-top: 20px; }
  button { font: inherit; font-weight: 600; padding: 12px 18px; border-radius: 10px; border: 1px solid var(--hairline-strong); background: var(--surface); color: var(--ink); cursor: pointer; flex: 1; }
  button:hover { background: var(--surface-2); }
  button.approve { flex: 2; background: var(--accent); border-color: var(--accent); color: var(--accent-ink); box-shadow: 0 6px 16px var(--accent-glow); }
  button.approve:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
  details { margin-top: 18px; border-top: 1px solid var(--hairline); padding-top: 14px; }
  summary { cursor: pointer; }
  pre { white-space: pre-wrap; background: var(--code-bg); border: 1px solid var(--hairline); padding: 12px; border-radius: 10px; margin: 12px 0; }
  .foot { text-align: center; margin: 16px 8px 0; color: var(--ink-faint); font-size: 12.5px; }

  .outcome { text-align: center; padding: 12px 0 4px; }
  .outcome p { color: var(--ink-muted); margin: 0 0 12px; }
  .badge { width: 56px; height: 56px; border-radius: 50%; display: grid; place-items: center; margin: 0 auto 16px; background: var(--surface-2); color: var(--ink-muted); }
  .badge svg { width: 26px; height: 26px; }
  .badge.ok { background: var(--success-soft); color: var(--success); }
  .badge.error { background: var(--danger-soft); color: var(--danger); }
  a.button { display: inline-block; margin-top: 4px; padding: 11px 18px; border-radius: 10px; background: var(--accent); color: var(--accent-ink); text-decoration: none; }
  a.button:hover { background: var(--accent-hover); }
  @media (max-width: 420px) { .card { padding: 22px 18px; } .actions { flex-direction: column; } }
`;

const svg = (paths: string, attrs = 'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'): string =>
  `<svg viewBox="0 0 24 24" aria-hidden="true" ${attrs}>${paths}</svg>`;
const ICON = {
  lock: svg('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
  agent: svg('<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 8V4M9 13v2M15 13v2"/><circle cx="12" cy="3.5" r="1"/>'),
  ok: svg('<path d="M5 12.5l4.5 4.5L19 7.5"/>'),
  declined: svg('<path d="M7 7l10 10M17 7L7 17"/>'),
  error: svg('<path d="M12 7v6M12 17h.01"/>'),
  start: svg('<path d="M10 7H6v10h4M14 8l4 4-4 4M18 12H10"/>'),
};
/** The Helix mark (design F, compact): three cables and three strands, coloured by the theme. */
const MARK =
  `<svg viewBox="28 28 144 144" aria-hidden="true" fill="none" stroke-width="5" stroke-linecap="round" stroke-linejoin="round">` +
  `<path class="cable" d="M45.3 55.223V166.7M53 78.056V166.7M60.7 85.723V166.7M139.3 33.3V108.277M147 33.3V115.944M154.7 33.3V138.777"/>` +
  `<path class="strand" d="M60.7,33.3 L60.7,55.223 A22.9,22.9 0 0 0 73.712,75.878 L132.938,104.231 A38.3,38.3 0 0 1 154.7,138.777 L154.7,166.7` +
  `M53,33.3 L53,55.223 A30.6,30.6 0 0 0 70.387,82.824 L129.613,111.176 A30.6,30.6 0 0 1 147,138.777 L147,166.7` +
  `M45.3,33.3 L45.3,55.223 A38.3,38.3 0 0 0 67.062,89.769 L126.288,118.122 A22.9,22.9 0 0 1 139.3,138.777 L139.3,166.7"/></svg>`;

function shell(title: string, body: string, foot = '', head = ''): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">${head}` +
    `<title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body><main>` +
    `<div class="brand"><span class="brand-mark">${MARK}HELIX ID</span><span class="secure">${ICON.lock}Secure consent</span></div>` +
    `<div class="card">${body}</div>${foot === '' ? '' : `<p class="foot">${foot}</p>`}</main></body></html>`;
}

const UTC_TIME = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' });

/** A time as the page shows it, e.g. "1 Dec 2026, 12:09 UTC". There is no script, so the reader's own time zone is not known. */
export function formatUtc(time: number | string): string {
  const at = new Date(time);
  return Number.isNaN(at.getTime()) ? String(time) : `${UTC_TIME.format(at)} UTC`;
}

/** What one duration card says: a short name, and under it when a grant allowed now would end. */
function durationText(choice: ConsentPage['durations'][number]): { name: string; detail: string } {
  if (choice.value === 'once') return { name: 'Just this once', detail: '5 minutes' };
  return { name: choice.value === 'window' ? 'Longest offered' : choice.label, detail: `until ${formatUtc(choice.validUntil)}` };
}

/**
 * For a request Helix made for an OAuth client: the app as it named itself
 * (never verified) and where the browser goes back to, so the user can tell
 * a look-alike app from the one they meant to connect.
 */
function clientNote(client: { name: string; redirectHost: string } | undefined): string {
  if (client === undefined) return '';
  return (
    `<div class="note" data-testid="consent-client">${ICON.agent}<span><strong>${escapeHtml(client.name)}</strong> (an unverified app) will receive this access ` +
    `and you will return to <strong data-testid="consent-client-host">${escapeHtml(client.redirectHost)}</strong>. Allow it only if you started this from that app.</span></div>`
  );
}

export function renderConsentPage(page: ConsentPage, actionBase: string): string {
  const { request } = page;
  const logo = request.display?.logoUrl;
  const service = escapeHtml(page.serviceName);
  const agent = escapeHtml(page.agentName);
  // Switched on to start with; the user switches off what the agent should not get. They belong to the Allow form.
  const scopes = request.grant.allowedAction
    .map(
      (scope) =>
        `<li><label class="choice"><input type="checkbox" name="scope" value="${escapeHtml(scope)}" form="consent-approve-form" checked data-testid="consent-scope-${escapeHtml(scope)}"> ` +
        `<code>${escapeHtml(scope)}</code><span class="state on">Allowed</span><span class="state off">Not allowed</span></label></li>`,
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
    .map((choice) => {
      const text = durationText(choice);
      return (
        `<label class="duration"><input type="radio" name="duration" value="${escapeHtml(choice.value)}" required data-testid="consent-duration-${escapeHtml(choice.value)}">` +
        `<b>${escapeHtml(text.name)}</b><small>${escapeHtml(text.detail)}</small><span class="dot"></span></label>`
      );
    })
    .join('');
  return shell(
    `${page.serviceName}: allow ${page.agentName}?`,
    `<header><div class="parties"><span class="party agent">${ICON.agent}</span><span class="link"></span>` +
      `<span class="party">${logo === undefined ? escapeHtml([...page.serviceName.trim()][0] ?? '') : `<img src="${escapeHtml(logo)}" alt="">`}</span></div>` +
      `<h1 data-testid="consent-title">${service}</h1>` +
      `<p><strong data-testid="consent-agent">${agent}</strong> asks to act for you at <strong>${service}</strong> with:</p></header>` +
      clientNote(request.display?.client) +
      `<h2>Permissions</h2><ul class="scopes" data-testid="consent-scopes">${scopes}</ul>` +
      `<p class="muted">Switch off anything you do not want to allow.</p>` +
      form(
        'approve',
        `<input type="hidden" name="grantDigest" value="${escapeHtml(request.grantDigest)}"><fieldset data-testid="consent-durations"><legend>Allow for</legend>` +
          `<div class="durations">${durations}</div></fieldset>`,
      ) +
      form('deny', '') +
      `<p class="muted">${service} asks for this until <strong data-testid="consent-window">${escapeHtml(formatUtc(request.grant.validUntil))}</strong> at the latest. ` +
      `You choose how long; when that time ends you are asked again. You can withdraw it at any time, at ${service} or by telling ${agent}.</p>` +
      `<div class="note">${ICON.lock}<span>Allowing signs a grant for what you left switched on, for as long as you chose, with a key Helix keeps for you at this service only; the service itself cannot sign for you.</span></div>` +
      `<div class="actions">${button('approve', 'Allow', 'approve')}${button('deny', 'Decline', 'deny')}</div>` +
      `<details><summary class="muted">What ${service} asks for, in full</summary><pre data-testid="consent-grant">${escapeHtml(JSON.stringify(request.grant, null, 2))}</pre>` +
      `<p class="muted">Agent <code>${escapeHtml(request.agentDid)}</code><br>Service <code>${escapeHtml(request.serviceDid)}</code><br>Digest <code>${escapeHtml(request.grantDigest)}</code></p></details>`,
    `Nothing is shared until you choose Allow.`,
  );
}

/**
 * The page without a pass: only the service knows who its user is, so consent
 * starts there (it logs the user in and sends them back here).
 */
export function renderStartAtService(serviceName: string, returnUrl: string | null): string {
  const link = returnUrl === null ? '' : `<p><a class="button" href="${escapeHtml(returnUrl)}" data-testid="consent-start-link">Go to ${escapeHtml(serviceName)}</a></p>`;
  return shell(
    'Start at the service',
    `<div class="outcome"><div class="badge">${ICON.start}</div><h1 data-testid="consent-start-at-service">Start at ${escapeHtml(serviceName)}</h1>` +
      `<p>This page opens from ${escapeHtml(serviceName)}, after you sign in there. Go back to the agent or to ${escapeHtml(serviceName)} and follow its link again.</p>` +
      `${link}</div>`,
  );
}

/**
 * The step back to an app on another origin after the page's own form post
 * (HelixID OAuth: the client's redirect_uri with a code or an error). Not a
 * redirect: browsers hold every redirect after a form post to the page's
 * `form-action 'self'`, and the app is elsewhere. A meta refresh is a new
 * navigation, so it goes; the link is there for a browser that does not
 * follow it.
 */
export function renderReturnToApp(url: string): string {
  const href = escapeHtml(url);
  return shell(
    'Returning you to the app',
    `<div class="outcome"><div class="badge ok">${ICON.ok}</div><h1 data-testid="oauth-return">Returning you to the app</h1>` +
      `<p>If nothing happens, continue yourself.</p><p><a class="button" href="${href}" data-testid="oauth-return-link">Continue</a></p></div>`,
    '',
    `<meta http-equiv="refresh" content="0; url=${href}">`,
  );
}

export function renderConsentOutcome(title: string, message: string, testId: string): string {
  const kind = testId === 'consent-approved' ? 'ok' : testId === 'consent-denied' ? 'declined' : 'error';
  return shell(
    title,
    `<div class="outcome"><div class="badge ${kind}">${ICON[kind]}</div><h1 data-testid="${escapeHtml(testId)}">${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></div>`,
  );
}
