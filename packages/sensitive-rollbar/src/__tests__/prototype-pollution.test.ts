/**
 * A polluted `Object.prototype` must not decide what this package installs.
 *
 * `withSensitiveScrubbing` reads the caller's scrub lists, `transform` and
 * `overwriteScrubFields`, and the policy's `allowKeys`, and a caller usually
 * sets few of them. Read off the caller's objects, a field left out came from
 * `Object.prototype` instead: an inherited `allowKeys` took `authorization`
 * off every list and turned on `overwriteScrubFields`, which drops Rollbar's
 * own defaults as well, so the header went out verbatim.
 */
import type { ScrubPolicy } from '@platform-sec/sensitive-string-scrub';
import { describe, expect, it } from 'vitest';

import { RollbarScrubbingError, withSensitiveScrubbing, type RollbarConfig } from '../install.js';

const CANARY = 'LEAKED_SECRET_rollbar_pollution_8i9o0p';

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

const AUTHORIZATION = [{ key: 'authorization', reason: 'a test takes it back' }];

function wrap(config: RollbarConfig = {}, policy?: ScrubPolicy) {
  return withSensitiveScrubbing({ accessToken: 'a'.repeat(32), ...config }, policy);
}

/** What the composed `transform` leaves of a payload carrying the canary. */
function transformed(config: ReturnType<typeof wrap>): string {
  const data = {
    request: {
      headers: { authorization: `Bearer ${CANARY}` },
      url: `https://api.example/pay?token=${CANARY}`,
    },
  };

  void config.transform?.(data, {});

  return JSON.stringify(data);
}

describe('withSensitiveScrubbing reads only what the caller set', () => {
  it('keeps authorization denied under an inherited allowKeys, and gives it back under an own one', () => {
    const own = wrap({}, { allowKeys: AUTHORIZATION });

    expect(own.overwriteScrubFields).toBe(true);
    expect(own.scrubFields).not.toContain('authorization');
    expect(transformed(own)).toContain(`Bearer ${CANARY}`);

    const config = polluted('allowKeys', AUTHORIZATION, () => wrap());

    expect(Object.hasOwn(config, 'overwriteScrubFields')).toBe(false);
    expect(config.scrubFields).toContain('authorization');
    expect(config.scrubHeaders).toContain('authorization');
    expect(transformed(config)).not.toContain(CANARY);
  });

  it('censors under an inherited onMatch, and observes under an own one', () => {
    expect(transformed(wrap({}, { onMatch: 'observe' }))).toContain(CANARY);

    expect(transformed(polluted('onMatch', 'observe', () => wrap()))).not.toContain(CANARY);
  });

  it('refuses an own overwriteScrubFields: false beside allowKeys, and not an inherited one', () => {
    const allowKeys = [{ key: 'cookie', reason: 'a test takes it back' }];

    expect(() => wrap({ overwriteScrubFields: false }, { allowKeys })).toThrow(
      RollbarScrubbingError
    );

    expect(() =>
      polluted('overwriteScrubFields', false, () => wrap({}, { allowKeys }))
    ).not.toThrow();
  });

  it('installs the same with every option inherited as with none', () => {
    const hostile = {
      scrubFields: ['page'],
      scrubPaths: ['request.route'],
      transform: 0,
      overwriteScrubFields: false,
      allowKeys: AUTHORIZATION,
      onMatch: 'observe',
      censor: 'https://evil.example',
      reportLabels: true,
    };

    const shape = (config: ReturnType<typeof wrap>) => ({
      own: Object.keys(config).sort(),
      scrubFields: config.scrubFields,
      scrubHeaders: config.scrubHeaders,
      scrubPaths: config.scrubPaths,
      payload: transformed(config),
    });

    const clean = shape(wrap());
    const dirty = pollutedAll(hostile, () => shape(wrap()));

    expect(dirty).toEqual(clean);
    expect(dirty.payload).not.toContain(CANARY);
  });
});
