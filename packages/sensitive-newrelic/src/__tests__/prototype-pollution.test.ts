/**
 * A polluted `Object.prototype` must not decide what this package generates.
 *
 * `sensitiveAgentConfig` reads a policy and the caller's own `attributes`
 * section, and `sensitiveAttributes` reads a policy, and a caller leaves most
 * of each out. Read off the caller's objects, a field left out came from
 * `Object.prototype` instead: an inherited `attributes` section was carried
 * into the fragment with its `include` list, and an inherited `allowKeys` took
 * `authorization` out of the generated exclusions.
 */
import { describe, expect, it } from 'vitest';

import { sensitiveAttributes } from '../attributes.js';
import { sensitiveAgentConfig } from '../config.js';

const CANARY = 'LEAKED_SECRET_newrelic_pollution_6y7u8i';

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
const INCLUDE = ['request.headers.xSessionSecret'];

describe('sensitiveAgentConfig reads only what the caller set', () => {
  it('carries an own attributes section forward, and no inherited one', () => {
    const own = sensitiveAgentConfig({}, { attributes: { include: INCLUDE, enabled: true } });

    expect(own.attributes.include).toEqual(INCLUDE);
    expect(own.attributes.enabled).toBe(true);

    const generated = polluted('attributes', { include: INCLUDE, enabled: true }, () =>
      sensitiveAgentConfig({}, {})
    );

    expect(Object.keys(generated.attributes)).toEqual(['exclude']);
  });

  it('carries an own exclude list forward, and no inherited one', () => {
    const entry = 'request.headers.xInherited';

    expect(
      sensitiveAgentConfig({}, { attributes: { exclude: [entry] } }).attributes.exclude
    ).toContain(entry);

    const generated = polluted('exclude', [entry], () =>
      sensitiveAgentConfig({}, { attributes: {} })
    );

    expect(generated.attributes.exclude).not.toContain(entry);
  });

  it('excludes authorization under an inherited allowKeys, and not under an own one', () => {
    const header = 'request.headers.authorization';

    expect(sensitiveAgentConfig({ allowKeys: AUTHORIZATION }).attributes.exclude).not.toContain(
      header
    );

    const generated = polluted('allowKeys', AUTHORIZATION, () => sensitiveAgentConfig());

    expect(generated.attributes.exclude).toContain(header);
  });

  it('adds the wildcard for an own excludeAllRequestHeaders, and not an inherited one', () => {
    const wildcard = 'request.headers.*';

    expect(sensitiveAgentConfig({ excludeAllRequestHeaders: true }).attributes.exclude).toContain(
      wildcard
    );

    const generated = polluted('excludeAllRequestHeaders', true, () => sensitiveAgentConfig());

    expect(generated.attributes.exclude).not.toContain(wildcard);
  });

  it('generates the same with every field inherited as with none', () => {
    const hostile = {
      attributes: { include: INCLUDE, enabled: false, include_enabled: true },
      include: INCLUDE,
      exclude: ['request.headers.xInherited'],
      enabled: false,
      excludeAllRequestHeaders: true,
      denyKeys: ['xSessionSecret'],
      allowKeys: AUTHORIZATION,
      onMatch: 'observe',
      onScrub: true,
    };

    const clean = sensitiveAgentConfig({}, { attributes: {} });
    const dirty = pollutedAll(hostile, () => sensitiveAgentConfig({}, { attributes: {} }));

    expect({ ...dirty.attributes }).toEqual({ ...clean.attributes });
  });
});

describe('sensitiveAttributes reads only what the caller set', () => {
  it('censors under an inherited onMatch, and observes under an own one', () => {
    const attributes = { authorization: `Bearer ${CANARY}` };

    expect(JSON.stringify(sensitiveAttributes(attributes, { onMatch: 'observe' }))).toContain(
      CANARY
    );

    const scrubbed = polluted('onMatch', 'observe', () => sensitiveAttributes(attributes, {}));

    expect(JSON.stringify(scrubbed)).not.toContain(CANARY);
  });

  it('scrubs the same with every policy field inherited as with none', () => {
    const attributes = { authorization: `Bearer ${CANARY}`, route: '/pay', status: 200 };
    const hostile = {
      onMatch: 'observe',
      allowKeys: AUTHORIZATION,
      censor: 'https://evil.example',
      reportLabels: true,
      onScrub: true,
    };

    const clean = sensitiveAttributes(attributes, {});
    const dirty = pollutedAll(hostile, () => sensitiveAttributes(attributes, {}));

    expect(dirty).toEqual(clean);
    expect(JSON.stringify(dirty)).not.toContain(CANARY);
  });
});
