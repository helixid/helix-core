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
 * How long a user may allow an agent for (Harish, 2026-11-28): the user
 * chooses on the consent page, and the one grant Helix signs is valid
 * exactly that long. The service's own `validUntil` is the longest on offer;
 * the shorter fixed choices are offered while they end before it.
 */

export interface ConsentDurationChoice {
  /** The form value of the choice. */
  value: string;
  /** What the page shows. */
  label: string;
  /** When a grant approved now with this choice ends (milliseconds since the epoch). */
  validUntil: number;
}

/** The fixed choices, shortest first. The shortest is long enough for the call that asked and little else. */
export const CONSENT_DURATIONS: ReadonlyArray<{ value: string; label: string; seconds: number }> = [
  { value: 'once', label: 'Just this once (5 minutes)', seconds: 5 * 60 },
  { value: '1h', label: '1 hour', seconds: 60 * 60 },
  { value: '1d', label: '1 day', seconds: 24 * 60 * 60 },
  { value: '7d', label: '7 days', seconds: 7 * 24 * 60 * 60 },
  { value: '30d', label: '30 days', seconds: 30 * 24 * 60 * 60 },
];

/** The choice that lasts as long as the service asks for. */
export const CONSENT_WINDOW_CHOICE = 'window';

/** The choices a page opened at `now` offers for a request whose service asks until `windowUntil`, shortest first. */
export function consentDurationChoices(now: number, windowUntil: number): ConsentDurationChoice[] {
  const fixed = CONSENT_DURATIONS.filter((choice) => now + choice.seconds * 1000 < windowUntil).map((choice) => ({
    value: choice.value,
    label: choice.label,
    validUntil: now + choice.seconds * 1000,
  }));
  return [...fixed, { value: CONSENT_WINDOW_CHOICE, label: `Until ${new Date(windowUntil).toISOString()}`, validUntil: windowUntil }];
}

/**
 * When a grant approved at `now` with the form value `duration` ends: never
 * after `windowUntil`. Undefined for a value that is not one of the choices.
 */
export function chosenValidUntil(duration: unknown, now: number, windowUntil: number): number | undefined {
  if (duration === CONSENT_WINDOW_CHOICE) return windowUntil;
  const fixed = CONSENT_DURATIONS.find((choice) => choice.value === duration);
  return fixed === undefined ? undefined : Math.min(windowUntil, now + fixed.seconds * 1000);
}
