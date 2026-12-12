/**
 * A polluted `Object.prototype` must not stand in for a setting the caller
 * left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Before the configuration and the attribution
 * were read through copies of what was set, an inherited `detectUnwrapped:
 * false` turned the unwrapped-value guard off, an inherited `label` relabelled
 * every column, and an inherited `reason` replaced the audit record's. Each
 * test starts with the own-field control, so a case that never reached the
 * read fails rather than passes.
 *
 * Prisma itself is not run under pollution: its own option reads are its own.
 * What is driven is the package's reads, through the functions that make them.
 */
import { SensitiveString, withRevealContext } from '@platform-sec/sensitive-string-core';
import { beforeAll, describe, expect, it } from 'vitest';

import { buildRevealContext, revealRawArgs } from '../args.js';
import { normalizeConfig } from '../config.js';
import { PrismaUnknownModelError } from '../errors.js';
import { assertNoUnwrapped } from '../guard.js';
import { wrapRows } from '../raw.js';
import { assertConfigMatchesSchema } from '../schema.js';
import { createBaseClient } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_prisma_pollution_1q9z';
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

const models = { User: { passwordHash: { klass: 'credential' } } } as const;

describe('normalizeConfig', () => {
  it('does not take an inherited detectUnwrapped: false as the guard turned off', () => {
    expect(normalizeConfig({ models, detectUnwrapped: false }).detectUnwrapped).toBe(false);

    polluted('detectUnwrapped', false, () => {
      expect(normalizeConfig({ models }).detectUnwrapped).toBe(true);
    });
  });

  it('does not take an inherited writeContext, or members of one, as the caller set', () => {
    expect(normalizeConfig({ models, writeContext: { name: 'own' } }).writeContext).toEqual({
      name: 'own',
    });

    polluted('writeContext', { name: 'evil', reason: 'evil' }, () => {
      expect(normalizeConfig({ models }).writeContext).toEqual({});
    });
    polluted('reason', 'evil', () => {
      expect(normalizeConfig({ models, writeContext: { name: 'own' } }).writeContext).toEqual({
        name: 'own',
      });
    });
  });

  it('does not label a column with an inherited label', () => {
    const own = wrapRows([{ token: CANARY }], { token: { klass: 'credential', label: 'own' } });
    expect(own[0]?.token.label).toBe('own');

    polluted('label', 'evil-label', () => {
      const field = normalizeConfig({ models }).models.get('user')?.fields.get('passwordHash');
      expect(field?.label).toBe('passwordHash');

      const [row] = wrapRows([{ token: CANARY }], { token: { klass: 'credential' } });
      expect(row?.token.label).toBe('token');
      expect(row?.token.reveal(CTX)).toBe(CANARY);
    });
  });

  it('normalizes as a clean run with nullable and list polluted', () => {
    const clean = normalizeConfig({ models }).models.get('user')?.fields.get('passwordHash');

    pollutedAll({ nullable: true, list: true }, () => {
      const field = normalizeConfig({ models }).models.get('user')?.fields.get('passwordHash');
      expect(field).toEqual(clean);
    });
  });
});

describe('the reveal attribution', () => {
  it('does not take an inherited reason from an ambient context that states none', () => {
    withRevealContext({ name: 'request', reason: 'own reason' }, () => {
      expect(buildRevealContext({ model: 'User' }).reason).toBe('own reason');
    });

    polluted('reason', 'evil-reason', () => {
      withRevealContext({ name: 'request' }, () => {
        expect(buildRevealContext({ model: 'User' }).reason).toBe('write to User');
      });
      expect(buildRevealContext({}).reason).toBe('database argument');
    });
  });

  it('attributes and refuses as a clean run with every member polluted', () => {
    const cleanContext = buildRevealContext({});
    const statement = [new SensitiveString(CANARY, 'credential', 'token')];
    const residue = { data: { klass: 'credential', label: 'token' } };
    const refusal = (fn: () => unknown): string => {
      try {
        fn();
      } catch (error) {
        return (error as Error).message;
      }
      return 'accepted';
    };
    const cleanRaw = refusal(() => revealRawArgs(statement, {}));
    const cleanUnwrapped = refusal(() => assertNoUnwrapped(residue, { operation: 'create' }));
    expect(cleanRaw).not.toBe('accepted');
    expect(cleanUnwrapped).not.toBe('accepted');

    pollutedAll(
      { name: 'evil-name', reason: 'evil-reason', model: 'EvilModel', operation: 'evil-op' },
      () => {
        const context = buildRevealContext({});
        expect(context.name).toBe(cleanContext.name);
        expect(context.reason).toBe(cleanContext.reason);
        expect({ ...context.tags }).toEqual({ ...cleanContext.tags });
        expect(refusal(() => revealRawArgs(statement, {}))).toBe(cleanRaw);
        expect(refusal(() => assertNoUnwrapped(residue, { operation: 'create' }))).toBe(
          cleanUnwrapped
        );
      }
    );
  });
});

describe('assertConfigMatchesSchema', () => {
  let client: Awaited<ReturnType<typeof createBaseClient>>;

  beforeAll(async () => {
    client = await createBaseClient();
  });

  it('does not take an inherited member for a model the client lacks', () => {
    const misspelt = normalizeConfig({ models: { Usr: { email: 'sensitive' } } });
    expect(() => assertConfigMatchesSchema({ usr: {} }, misspelt)).not.toThrow();
    expect(() => assertConfigMatchesSchema(client, misspelt)).toThrow(PrismaUnknownModelError);

    polluted('usr', {}, () => {
      expect(() => assertConfigMatchesSchema(client, misspelt)).toThrow(PrismaUnknownModelError);
    });
  });

  it('checks as a clean run with an inherited runtime data model', () => {
    const config = normalizeConfig({ models: { User: { email: 'sensitive' } } });
    expect(() => assertConfigMatchesSchema({ user: {} }, config)).not.toThrow();

    polluted('_runtimeDataModel', { models: { User: { fields: [] } } }, () => {
      expect(() => assertConfigMatchesSchema({ user: {} }, config)).not.toThrow();
      expect(() => assertConfigMatchesSchema(client, config)).not.toThrow();
    });
  });
});
