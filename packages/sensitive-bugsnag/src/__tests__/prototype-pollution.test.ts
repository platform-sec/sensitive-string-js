/**
 * A polluted `Object.prototype` must not decide what this package installs.
 *
 * `withSensitiveScrubbing` reads the caller's `redactedKeys` and callback lists
 * to compose with, and a caller usually sets none of them. Read off the
 * caller's object, a field left out came from `Object.prototype` instead: an
 * inherited `onError` that is not a function joined the list ahead of the
 * scrubber, the SDK refused the list as a whole, and the event went out with
 * the scrubber gone. Measured below against `@bugsnag/js` itself.
 *
 * Each case pollutes around `withSensitiveScrubbing` alone and delivers after
 * the field is gone again, so what is measured is this package's read and not
 * the SDK's own.
 */
import type { ScrubPolicy } from '@platform-sec/sensitive-string-scrub';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { withSensitiveScrubbing, type BugsnagConfig } from '../install.js';
import { createClient, notify, startEndpoint, type Endpoint } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_bugsnag_pollution_5t6y7u';

const API_KEY = '0'.repeat(32);

const prototype = Object.prototype as unknown as Record<string, unknown>;

let endpoint: Endpoint;

beforeEach(async () => {
  endpoint = await startEndpoint();
});

afterEach(async () => {
  await endpoint.close();
});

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

function wrap(config: Partial<BugsnagConfig> = {}, policy?: ScrubPolicy) {
  return withSensitiveScrubbing({ apiKey: API_KEY, ...config }, policy);
}

/**
 * Deliver one event carrying the canary in a denied header and in a URL, and
 * return what the endpoint received for it.
 */
async function deliver(config: ReturnType<typeof wrap>): Promise<string> {
  const before = endpoint.capture.bodies.length;
  const client = createClient(endpoint, config);

  client.setContext(`/pay?token=${CANARY}`);
  client.addMetadata('request', { headers: { authorization: `Bearer ${CANARY}` } });

  await notify(client, new Error('boom'));

  const raw = endpoint.capture.bodies
    .slice(before)
    .map((entry) => entry.body)
    .join('\n');

  expect(raw, 'no event was delivered').toContain('boom');

  return raw;
}

describe('withSensitiveScrubbing reads only what the caller set', () => {
  it('scrubs under an inherited onError, and runs an own one', async () => {
    const calls: string[] = [];
    const own = wrap({ onError: () => void calls.push('user') });

    expect(await deliver(own)).not.toContain(CANARY);
    expect(calls).toEqual(['user']);

    const config = polluted('onError', 0, () => wrap());

    expect(await deliver(config)).not.toContain(CANARY);
  });

  it('composes no inherited onBreadcrumb or onSession', () => {
    const own = wrap({ onBreadcrumb: () => true, onSession: () => true });

    expect(own.onBreadcrumb).toHaveLength(2);
    expect(own.onSession).toHaveLength(2);

    const config = polluted('onBreadcrumb', 0, () => polluted('onSession', 0, () => wrap()));

    expect(config.onBreadcrumb).toHaveLength(1);
    expect(config.onSession).toHaveLength(1);
  });

  it('unions an own redactedKeys list, and ignores an inherited one', () => {
    expect(wrap({ redactedKeys: ['x-extra'] }).redactedKeys).toContain('x-extra');

    expect(polluted('redactedKeys', ['x-extra'], () => wrap()).redactedKeys).not.toContain(
      'x-extra'
    );
    expect(() => polluted('redactedKeys', true, () => wrap())).not.toThrow();
  });

  it('censors under an inherited onMatch, and observes under an own one', async () => {
    expect(await deliver(wrap({}, { onMatch: 'observe' }))).toContain(CANARY);

    expect(await deliver(polluted('onMatch', 'observe', () => wrap()))).not.toContain(CANARY);
  });

  it('installs the same with every option inherited as with none', async () => {
    const hostile = {
      redactedKeys: ['x-extra'],
      onError: 0,
      onBreadcrumb: 0,
      onSession: 0,
      onMatch: 'observe',
      allowKeys: [{ key: 'authorization', reason: 'hostile' }],
      urlKeys: [],
      censor: 'https://evil.example',
    };

    const shape = (config: ReturnType<typeof wrap>) => ({
      redactedKeys: config.redactedKeys,
      onError: (config.onError as unknown[]).length,
      onBreadcrumb: (config.onBreadcrumb as unknown[]).length,
      onSession: (config.onSession as unknown[]).length,
    });

    const clean = wrap();
    const dirty = pollutedAll(hostile, () => wrap());

    expect(shape(dirty)).toEqual(shape(clean));
    expect(await deliver(dirty)).not.toContain(CANARY);
  });
});
