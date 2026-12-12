/**
 * A polluted `Object.prototype` must not decide what this package installs.
 *
 * `withSensitiveScrubbing` reads the caller's options for the hooks to compose
 * and the integrations to append to, and both are usually left out. Read off
 * the caller's object, a field left out came from `Object.prototype` instead:
 * a merge of untrusted JSON that wrote `{"__proto__": {"integrations":
 * [{"name": "SensitiveScrubbing"}]}}` stopped the real integration from being
 * appended, and one that wrote `onMatch` or `allowKeys` reached the policy.
 */
import type { ErrorEvent, NodeOptions } from '@sentry/node';
import type { ScrubPolicy } from '@platform-sec/sensitive-string-scrub';
import { describe, expect, it } from 'vitest';

import { SentryScrubbingError, withSensitiveScrubbing } from '../install.js';
import { INTEGRATION_NAME } from '../integration.js';

const CANARY = 'LEAKED_SECRET_sentry_pollution_2w3e4r';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
function polluted<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

/** Run `fn` with every field of `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  const names = Object.keys(fields);

  for (const name of names) {
    expect(Object.hasOwn(Object.prototype, name)).toBe(false);
  }

  try {
    for (const name of names) {
      prototype[name] = fields[name];
    }

    return fn();
  } finally {
    for (const name of names) {
      delete prototype[name];
    }
  }
}

/** Whether the scrubbing integration, the one with a `setup`, was appended. */
function installsIntegration(wrapped: NodeOptions): boolean {
  const integrations = wrapped.integrations as { name: string; setup?: unknown }[];

  return integrations.some(
    (integration) =>
      integration.name === INTEGRATION_NAME && typeof integration.setup === 'function'
  );
}

function event(): ErrorEvent {
  return { type: undefined, request: { headers: { authorization: `Bearer ${CANARY}` } } };
}

/** What the composed `beforeSend` sends for an event carrying the canary. */
function sent(options: NodeOptions, policy?: ScrubPolicy): string {
  const wrapped = withSensitiveScrubbing(options, policy);

  return JSON.stringify(wrapped.beforeSend?.(event(), {}));
}

describe('withSensitiveScrubbing reads only what the caller set', () => {
  it('appends the integration under inherited integrations, and keeps an own list as given', () => {
    const decoy = [{ name: INTEGRATION_NAME }] as unknown as NonNullable<
      NodeOptions['integrations']
    >;

    expect(installsIntegration(withSensitiveScrubbing({ integrations: decoy }))).toBe(false);

    expect(
      polluted('integrations', decoy, () => installsIntegration(withSensitiveScrubbing({})))
    ).toBe(true);
  });

  it('refuses an own sendDefaultPii, and is not refused by an inherited one', () => {
    expect(() => withSensitiveScrubbing({ sendDefaultPii: true })).toThrow(SentryScrubbingError);

    expect(() => polluted('sendDefaultPii', true, () => withSensitiveScrubbing({}))).not.toThrow();
  });

  it('censors under an inherited onMatch, and observes under an own one', () => {
    expect(sent({}, { onMatch: 'observe' })).toContain(CANARY);

    expect(polluted('onMatch', 'observe', () => sent({}))).not.toContain(CANARY);
  });

  it('keeps authorization denied under inherited allowKeys', () => {
    const allowKeys = [{ key: 'authorization', reason: 'a test takes it back' }];

    expect(sent({}, { allowKeys })).toContain(CANARY);

    expect(polluted('allowKeys', allowKeys, () => sent({}))).not.toContain(CANARY);
  });

  it('installs the same with every option inherited as with none', () => {
    const hostile = {
      integrations: [{ name: INTEGRATION_NAME }],
      sendDefaultPii: false,
      beforeSend: true,
      beforeSendTransaction: true,
      beforeSendSpan: true,
      beforeSendLog: true,
      beforeSendMetric: true,
      beforeBreadcrumb: true,
      onMatch: 'observe',
      reportLabels: true,
      censor: 'https://evil.example',
    };

    const shape = (wrapped: NodeOptions) => ({
      integration: installsIntegration(wrapped),
      integrations: (wrapped.integrations as { name: string }[]).map((entry) => entry.name),
      own: Object.keys(wrapped).sort(),
      event: JSON.stringify(wrapped.beforeSend?.(event(), {})),
    });

    const clean = shape(withSensitiveScrubbing({}));
    const dirty = pollutedAll(hostile, () => shape(withSensitiveScrubbing({})));

    expect(dirty).toEqual(clean);
    expect(dirty.event).not.toContain(CANARY);
  });
});
