/**
 * A polluted `Object.prototype` must not loosen a scrub policy.
 *
 * Every field of a `ScrubPolicy` is optional and the default of each is the
 * safe one, so a caller usually leaves most of them out. Read off the caller's
 * object, each field left out came from `Object.prototype` instead, and a merge
 * of untrusted JSON that wrote `{"__proto__": {"onMatch": "observe"}}` anywhere
 * in the process sent every `authorization` header to the vendor verbatim. The
 * vendor packages all resolve through `mergeScrubPolicy` and
 * `resolveScrubPolicy`, so this is where their policies are read.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { describe, expect, it } from 'vitest';

import { guardedScrub } from '../failure.js';
import { mergeScrubPolicy, resolveScrubPolicy, ScrubPolicyError } from '../policy.js';
import type { ScrubAllowance, ScrubPolicy } from '../types.js';
import { scrubPayload } from '../walk.js';

const CANARY = 'LEAKED_SECRET_scrub_pollution_7u8i9o';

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

function headers(): Record<string, unknown> {
  return { request: { headers: { authorization: `Bearer ${CANARY}`, cookie: `s=${CANARY}` } } };
}

/** The serialized scrub of a payload carrying the canary in denied headers. */
function scrubbedWith(policy: ScrubPolicy): string {
  return JSON.stringify(scrubPayload(headers(), resolveScrubPolicy(policy), 'event').payload);
}

const AUTHORIZATION: ScrubAllowance = { key: 'authorization', reason: 'a test takes it back' };

/** Every field of a policy, each with a value that would loosen or break it. */
const HOSTILE: Record<keyof ScrubPolicy, unknown> = {
  denyKeys: ['page'],
  allowKeys: [AUTHORIZATION],
  denyPaths: ['request.route'],
  urlKeys: ['request.headers.cookie'],
  denyValues: ['jwt'],
  censor: 'https://evil.example',
  onMarker: 'ignore',
  onMatch: 'observe',
  reportLabels: true,
  onScrub: true,
};

describe('resolveScrubPolicy reads only what the caller set', () => {
  it('censors under an inherited onMatch, and observes under an own one', () => {
    expect(scrubbedWith({ onMatch: 'observe' })).toContain(CANARY);

    const scrubbed = polluted('onMatch', 'observe', () => scrubbedWith({}));

    expect(scrubbed).not.toContain(CANARY);
    expect(scrubbed).toContain('[SCRUBBED]');
  });

  it('keeps a default denied key under inherited allowKeys, and gives it back under own ones', () => {
    expect(scrubbedWith({ allowKeys: [AUTHORIZATION] })).toContain(`Bearer ${CANARY}`);

    expect(polluted('allowKeys', [AUTHORIZATION], () => scrubbedWith({}))).not.toContain(CANARY);
  });

  it('refuses an allowKeys entry whose reason is only inherited', () => {
    expect(scrubbedWith({ allowKeys: [AUTHORIZATION] })).toContain(`Bearer ${CANARY}`);

    const bare = { key: 'authorization' } as unknown as ScrubAllowance;

    expect(() =>
      polluted('reason', 'an attacker wrote this', () => resolveScrubPolicy({ allowKeys: [bare] }))
    ).toThrow(ScrubPolicyError);
  });

  it('refuses an allowKeys entry whose key is only inherited', () => {
    const nameless = { reason: 'no key named' } as unknown as ScrubAllowance;

    expect(() =>
      polluted('key', 'authorization', () => resolveScrubPolicy({ allowKeys: [nameless] }))
    ).toThrow(ScrubPolicyError);
  });

  it('leaves labels out of the report under an inherited reportLabels', () => {
    const payload = { value: new SensitiveString(CANARY, 'sensitive', 'customer-ssn') };

    expect(
      scrubPayload(payload, resolveScrubPolicy({ reportLabels: true }), 'event').report.labels
    ).toEqual(['customer-ssn']);

    const report = polluted(
      'reportLabels',
      true,
      () => scrubPayload(payload, resolveScrubPolicy({}), 'event').report
    );

    expect(report.labels).toBeUndefined();
  });

  it('writes the default censor under an inherited one', () => {
    expect(scrubbedWith({ censor: '[MINE]' })).toContain('[MINE]');

    const scrubbed = polluted('censor', 'https://evil.example', () => scrubbedWith({}));

    expect(scrubbed).toContain('[SCRUBBED]');
    expect(scrubbed).not.toContain('evil.example');
  });

  it('counts markers under an inherited onMarker', () => {
    const payload = { message: 'upstream sent [REDACTED:credential]' };

    expect(
      scrubPayload(payload, resolveScrubPolicy({ onMarker: 'ignore' }), 'event').report.markersSeen
    ).toBe(0);

    const report = polluted(
      'onMarker',
      'ignore',
      () => scrubPayload(payload, resolveScrubPolicy({}), 'event').report
    );

    expect(report.markersSeen).toBe(1);
  });

  it('resolves the same policy with every field inherited as with none', () => {
    const clean = resolveScrubPolicy({});
    const dirty = pollutedAll(HOSTILE, () => resolveScrubPolicy({}));

    expect(dirty).toEqual(clean);
  });
});

describe('mergeScrubPolicy reads only what each side set', () => {
  it('takes the caller own onMatch, and neither side an inherited one', () => {
    expect(mergeScrubPolicy({ denyKeys: ['x'] }, { onMatch: 'observe' }).onMatch).toBe('observe');

    const merged = polluted('onMatch', 'observe', () => mergeScrubPolicy({ denyKeys: ['x'] }, {}));

    expect(merged.onMatch).toBe('censor');
    expect(scrubbedWith(merged)).not.toContain(CANARY);
  });

  it('carries no inherited allowKeys into the merged policy', () => {
    expect(scrubbedWith(mergeScrubPolicy({}, { allowKeys: [AUTHORIZATION] }))).toContain(CANARY);

    const merged = polluted('allowKeys', [AUTHORIZATION], () => mergeScrubPolicy({}, {}));

    expect(Object.hasOwn(merged, 'allowKeys')).toBe(false);
    expect(scrubbedWith(merged)).not.toContain(CANARY);
  });

  it('refuses an allowKeys entry whose key is only inherited', () => {
    const vendor = { denyKeys: ['x-vendor-secret'] };
    const nameless = [{ reason: 'no key named' }] as unknown as ScrubAllowance[];

    // An entry with no key is a caller's mistake, and stays one.
    expect(() => mergeScrubPolicy(vendor, { allowKeys: nameless })).toThrow(TypeError);
    expect(() =>
      polluted('key', 'x-vendor-secret', () => mergeScrubPolicy(vendor, { allowKeys: nameless }))
    ).toThrow(TypeError);
  });

  it('merges the same policy with every field inherited as with none', () => {
    const vendor = { denyKeys: ['x-vendor'], denyPaths: ['vendor.path'] };
    const clean = mergeScrubPolicy(vendor, {});
    const dirty = pollutedAll(HOSTILE, () => mergeScrubPolicy(vendor, {}));

    expect({ ...dirty }).toEqual({ ...clean });
  });
});

describe('guardedScrub reads only what the seam set', () => {
  function reports(options: { reportSuccess?: boolean }): number {
    let calls = 0;
    const scrub = guardedScrub<Record<string, unknown>>({
      kind: 'event',
      policy: resolveScrubPolicy({ onScrub: () => (calls += 1) }),
      stub: () => null,
      ...options,
    });

    expect(JSON.stringify(scrub(headers()).payload)).not.toContain(CANARY);

    return calls;
  }

  it('reports under an inherited reportSuccess, and stays quiet under an own one', () => {
    expect(reports({ reportSuccess: false })).toBe(0);
    expect(polluted('reportSuccess', false, () => reports({}))).toBe(1);
  });
});
