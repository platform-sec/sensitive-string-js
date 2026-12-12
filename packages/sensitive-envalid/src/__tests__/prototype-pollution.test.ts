/**
 * A polluted `Object.prototype` must not stand in for a validator option the
 * caller left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Before the spec was read through a copy of what
 * was set, and handed to envalid with a null prototype, an inherited
 * `sensitiveDefault` or `default` became the value of every missing
 * credential: a value whoever polluted the prototype knows. Each test starts
 * with the own-field control, so a case that never reached the read fails
 * rather than passes.
 */
import { str } from 'envalid';
import { describe, expect, it } from 'vitest';

import { cleanEnvSafe } from '../clean-env.js';
import { EnvValidationError } from '../errors.js';
import { credential, sensitiveMeta } from '../validators.js';

const CANARY = 'LEAKED_SECRET_envalid_pollution_6y5t';
const ATTACKER = 'attacker-known-secret';
const CTX = { name: 'test', reason: 'prototype pollution' };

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

/** Every field in `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  const entries = Object.entries(fields);
  for (const [field] of entries) expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  for (const [field, value] of entries) prototype[field] = value;

  try {
    return fn();
  } finally {
    for (const [field] of entries) delete prototype[field];
  }
}

describe('a missing credential', () => {
  it('is not filled from an inherited sensitiveDefault', () => {
    const own = cleanEnvSafe({}, { JWT_SECRET: credential({ sensitiveDefault: ATTACKER }) });
    expect(own.JWT_SECRET.reveal(CTX)).toBe(ATTACKER);

    polluted('sensitiveDefault', ATTACKER, () => {
      expect(() => cleanEnvSafe({}, { JWT_SECRET: credential() })).toThrow(EnvValidationError);
    });
  });

  it('is not filled from an inherited default envalid reads', () => {
    expect('default' in credential({ sensitiveDefault: ATTACKER })).toBe(true);

    polluted('default', ATTACKER, () => {
      expect('default' in credential()).toBe(false);
      expect(() => cleanEnvSafe({}, { JWT_SECRET: credential() })).toThrow(EnvValidationError);
    });
  });
});

describe('a present credential', () => {
  it('is not labelled by an inherited label', () => {
    const own = cleanEnvSafe({ JWT_SECRET: CANARY }, { JWT_SECRET: credential({ label: 'jwt' }) });
    expect(own.JWT_SECRET.label).toBe('jwt');

    polluted('label', 'evil-label', () => {
      const env = cleanEnvSafe({ JWT_SECRET: CANARY }, { JWT_SECRET: credential() });
      expect(env.JWT_SECRET.label).toBe('JWT_SECRET');
      expect(env.JWT_SECRET.reveal(CTX)).toBe(CANARY);
    });
  });

  it('cleans as a clean run with every other option polluted', () => {
    const source = { JWT_SECRET: CANARY };
    const clean = cleanEnvSafe(source, { JWT_SECRET: credential() });

    pollutedAll(
      {
        format: { detail: 'evil' },
        requiredWhen: true,
        choices: ['evil.example'],
        desc: 'https://evil.example',
        example: 'https://evil.example',
        docs: 'https://evil.example',
        __sensitiveStringMeta: { klass: 'credential' },
      },
      () => {
        const env = cleanEnvSafe(source, { JWT_SECRET: credential() });
        expect(env.JWT_SECRET.reveal(CTX)).toBe(clean.JWT_SECRET.reveal(CTX));
        expect(env.JWT_SECRET.label).toBe(clean.JWT_SECRET.label);
      }
    );
  });
});

describe('an envalid validator', () => {
  // envalid's own validators are envalid's objects, and its read of their
  // `choices` is envalid's: that one is left out here.
  it('is not taken for a sensitive one on an inherited marker', () => {
    const source = { JWT_SECRET: CANARY, PORT: '8080' };
    const clean = cleanEnvSafe(source, { JWT_SECRET: credential(), PORT: str() });
    expect(sensitiveMeta(credential())?.klass).toBe('credential');

    polluted('__sensitiveStringMeta', { klass: 'credential' }, () => {
      expect(sensitiveMeta(str())).toBeUndefined();
      const env = cleanEnvSafe(source, { JWT_SECRET: credential(), PORT: str() });
      expect(env.PORT).toBe(clean.PORT);
      expect(env.JWT_SECRET.reveal(CTX)).toBe(CANARY);
    });
  });
});

describe('cleanEnvSafe options', () => {
  it('does not take an inherited extraInspectables as names the proxy answers for', () => {
    const own = cleanEnvSafe({ A: '1' }, { A: str() }, { extraInspectables: ['B'] });
    expect((own as Record<string, unknown>)['B']).toBeUndefined();

    polluted('extraInspectables', ['B'], () => {
      const env = cleanEnvSafe({ A: '1' }, { A: str() });
      expect(() => (env as Record<string, unknown>)['B']).toThrow();
    });
  });
});
