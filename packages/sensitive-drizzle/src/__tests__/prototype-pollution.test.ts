/**
 * A polluted `Object.prototype` must not stand in for an option the caller
 * left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Before this package read its options through
 * copies of what was set, an inherited `refuse: false` turned the parameter
 * guard off, an inherited `allowUnguarded` or `allowCachedPlaintext` passed a
 * deployment `checkSchema()` exists to refuse, an inherited `keys` entry sent a
 * classified raw column back as a plain string, and an inherited `label`,
 * `name` or `reason` went into every value and audit record a column made.
 * Each test starts with the own-field control, so a case that never reached
 * the read fails rather than passes.
 *
 * Tables and columns are built before the prototype is polluted where the
 * test is about a read made later, as they are in a process: a schema module
 * loads at boot, and the pollution arrives with a request.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import type { AuditContext } from '@platform-sec/sensitive-string-core';
import { integer, sqliteTable, text } from 'drizzle-orm/sqlite-core';
import { pgTable } from 'drizzle-orm/pg-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkSchema } from '../check.js';
import { resetClassifiedColumnNames, resetPlainWriteReports, sensitiveMapping } from '../column.js';
import {
  DrizzleCacheRefusedError,
  DrizzleDriftError,
  DrizzleGuardMissingError,
  DrizzleParameterRefusedError,
} from '../errors.js';
import { loggerBrand, sensitiveLogger } from '../logger.js';
import { sensitiveVarchar as pgSensitiveVarchar } from '../pg.js';
import { hydrateRawRows } from '../raw.js';
import { sensitiveText } from '../sqlite.js';
import type { DatabaseLike, LoggerLike } from '../types.js';

const CANARY = 'LEAKED_SECRET_drizzle_pollution_8u7y';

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

/** The context a column write revealed under, read off the value's reveal. */
function writeContextOf(mapping: ReturnType<typeof sensitiveMapping<'credential'>>): AuditContext {
  const value = new SensitiveString(CANARY, 'credential');
  const spy = vi.spyOn(value, 'reveal');
  expect(mapping.toDriver(value)).toBe(CANARY);
  return spy.mock.calls[0]?.[0] as AuditContext;
}

/** A cache object tagged the way Drizzle tags its own entities. */
function upstashCache(): unknown {
  class Fake {}
  Object.defineProperty(Fake, Symbol.for('drizzle:entityKind'), { value: 'UpstashCache' });
  return new Fake();
}

beforeEach(() => {
  resetClassifiedColumnNames();
  resetPlainWriteReports();
});

afterEach(() => {
  resetClassifiedColumnNames();
  resetPlainWriteReports();
});

describe('checkSchema', () => {
  const plainSchema = () => ({
    users: sqliteTable('users', {
      id: integer('id').primaryKey(),
      email: sensitiveText('email', { table: 'users' }),
    }),
  });

  it('does not read an inherited allowUnguarded as a waiver', () => {
    const schema = plainSchema();
    const unguarded: DatabaseLike = { session: { logger: undefined } };

    expect(() => checkSchema(unguarded, schema, { allowUnguarded: true })).not.toThrow();

    polluted('allowUnguarded', true, () => {
      expect(() => checkSchema(unguarded, schema)).toThrow(DrizzleGuardMissingError);
      expect(() => checkSchema(unguarded, schema, {})).toThrow(DrizzleGuardMissingError);
    });
  });

  it('does not read an inherited allowCachedPlaintext as a waiver', () => {
    const schema = plainSchema();
    const cached: DatabaseLike = { session: { logger: sensitiveLogger(), cache: upstashCache() } };

    expect(() => checkSchema(cached, schema, { allowCachedPlaintext: true })).not.toThrow();

    polluted('allowCachedPlaintext', true, () => {
      expect(() => checkSchema(cached, schema, {})).toThrow(DrizzleCacheRefusedError);
    });
  });

  it('does not read an inherited allowColumnDefaults as a waiver', () => {
    const schema = {
      users: sqliteTable('users', {
        id: integer('id').primaryKey(),
        email: sensitiveText('email').default(new SensitiveString(CANARY, 'sensitive')),
      }),
    };
    const db: DatabaseLike = { session: { logger: sensitiveLogger() } };

    expect(() => checkSchema(db, schema, { allowColumnDefaults: true })).not.toThrow();

    polluted('allowColumnDefaults', true, () => {
      expect(() => checkSchema(db, schema, {})).toThrow(DrizzleDriftError);
    });
  });

  it('does not read an inherited requireClassified as the list the caller gave', () => {
    const schema = {
      users: sqliteTable('users', {
        id: integer('id').primaryKey(),
        email: sensitiveText('email'),
        ssn: text('ssn'),
      }),
    };
    const db: DatabaseLike = { session: { logger: sensitiveLogger() } };

    expect(() => checkSchema(db, schema, { requireClassified: ['ssn'] })).toThrow(
      DrizzleDriftError
    );

    polluted('requireClassified', ['ssn'], () => {
      expect(checkSchema(db, schema, {}).classified.map((c) => c.path)).toEqual(['users.email']);
    });
  });
});

describe('sensitiveLogger', () => {
  it('does not read an inherited refuse: false as turning the guard off', () => {
    const param = new SensitiveString(CANARY, 'credential', 'token');

    expect(() => sensitiveLogger({ refuse: false }).logQuery('select ?', [param])).not.toThrow();

    polluted('refuse', false, () => {
      const logger = sensitiveLogger();
      expect(loggerBrand(logger)?.refuse).toBe(true);
      expect(() => logger.logQuery('select ?', [param])).toThrow(DrizzleParameterRefusedError);
      // checkSchema reads the same brand, so the database still counts as guarded.
      expect(() =>
        checkSchema({ session: { logger } }, { users: sqliteTable('u', { e: sensitiveText('e') }) })
      ).not.toThrow();
    });
  });

  it('reads none of its other options from the prototype', () => {
    const run = (): unknown[][] => {
      const seen: unknown[][] = [];
      const inner: LoggerLike = { logQuery: (_query, params) => seen.push(params) };
      sensitiveLogger({ inner }).logQuery('select * from t where nickname = ?', ['plain', 1]);
      // No inner logger of the caller's: nothing is logged, and nothing throws.
      sensitiveLogger().logQuery('select 1', ['plain']);
      return seen;
    };

    const clean = run();
    expect(clean).toEqual([['plain', 1]]);

    const hostile = {
      redactAllParameters: true,
      alsoClassified: ['nickname'],
      inner: { logQuery: 'https://evil.example' },
    };
    expect(pollutedAll(hostile, run)).toEqual(clean);
  });
});

describe('hydrateRawRows', () => {
  const table = sqliteTable('users', {
    id: integer('id').primaryKey(),
    name: text('name'),
    email: sensitiveText('email'),
  });

  it('does not read an inherited keys map as the caller remapping a classified key', () => {
    const [remapped] = hydrateRawRows([{ email: CANARY }], table, { keys: { email: 'name' } });
    expect(remapped?.['email']).toBe(CANARY);

    polluted('keys', { email: 'name' }, () => {
      const [row] = hydrateRawRows([{ email: CANARY }], table);
      expect(row?.['email']).toBeInstanceOf(SensitiveString);
      expect(JSON.stringify(row)).not.toContain(CANARY);
    });
  });

  it('does not read an inherited entry of the caller keys map', () => {
    polluted('email', 'name', () => {
      const [row] = hydrateRawRows([{ email: CANARY }], table, { keys: {} });
      expect(row?.['email']).toBeInstanceOf(SensitiveString);
      expect(JSON.stringify(row)).not.toContain(CANARY);
    });
  });

  it('reads none of its other options from the prototype', () => {
    const run = () =>
      hydrateRawRows([{ email: CANARY, extra: 1 }], table).map((row) => ({
        wrapped: row['email'] instanceof SensitiveString,
        extra: row['extra'],
      }));

    const clean = run();
    expect(clean).toEqual([{ wrapped: true, extra: 1 }]);
    expect(pollutedAll({ allowUnknownKeys: false }, run)).toEqual(clean);
  });
});

describe('a classified column', () => {
  it('does not take an inherited label', () => {
    expect(
      sensitiveMapping('sensitive', 'text', 'email', { label: 'custom' }).fromDriver(CANARY).label
    ).toBe('custom');

    polluted('label', 'public', () => {
      const value = sensitiveMapping('sensitive', 'text', 'email').fromDriver(CANARY);
      expect(value.label).toBe('email');
      expect(String(value)).not.toContain(CANARY);
    });
  });

  it('does not take an inherited name into the write context', () => {
    expect(
      writeContextOf(sensitiveMapping('credential', 'text', 'token', { name: 'own' })).name
    ).toBe('own');

    polluted('name', 'evil-name', () => {
      const ctx = writeContextOf(sensitiveMapping('credential', 'text', 'token', {}));
      expect(ctx.name).toBe('drizzle:token');
    });
  });

  it('does not take an inherited reason into the write context', () => {
    expect(
      writeContextOf(sensitiveMapping('credential', 'text', 'token', { reason: 'own' })).reason
    ).toBe('own');

    polluted('reason', 'evil-reason', () => {
      const ctx = writeContextOf(sensitiveMapping('credential', 'text', 'token', {}));
      expect(ctx.reason).toBe('column write or predicate');
    });
  });

  it('does not take an inherited table into its path or the write context', () => {
    expect(
      writeContextOf(sensitiveMapping('credential', 'text', 'token', { table: 'users' })).tags
    ).toMatchObject({ table: 'users' });

    polluted('table', 'evil_table', () => {
      const ctx = writeContextOf(sensitiveMapping('credential', 'text', 'token', {}));
      expect(ctx.name).toBe('drizzle:token');
      // Own fields only: `toHaveProperty` would find the polluted one inherited.
      expect(Object.hasOwn(ctx.tags ?? {}, 'table')).toBe(false);
    });
  });

  it('reads none of its other options from the prototype', () => {
    const run = () => {
      const mapping = sensitiveMapping('sensitive', 'text', 'email', {});
      const viaFactory = sqliteTable('t', { e: sensitiveText('e') }).e;
      const varchar = pgTable('t', { e: pgSensitiveVarchar('e', {}) }).e;
      return {
        plainWrite: mapping.toDriver('literal'),
        wrappedWrite: mapping.toDriver(new SensitiveString(CANARY, 'sensitive')) === CANARY,
        factoryWrite: viaFactory.mapToDriverValue('literal'),
        factoryLabel: (viaFactory.mapFromDriverValue(CANARY) as SensitiveString).label,
        varcharType: varchar.getSQLType(),
      };
    };

    const clean = run();
    expect(clean).toEqual({
      plainWrite: 'literal',
      wrappedWrite: true,
      factoryWrite: 'literal',
      factoryLabel: 'e',
      varcharType: 'varchar',
    });

    const hostile = {
      onPlainWrite: 'https://evil.example',
      strictWrites: true,
      strictContext: true,
      length: 1,
    };
    expect(pollutedAll(hostile, run)).toEqual(clean);
  });

  it('keeps the options a caller sets', () => {
    const varchar = pgTable('t', { e: pgSensitiveVarchar('e', { length: 8 }) }).e;
    expect(varchar.getSQLType()).toBe('varchar(8)');

    class Options {
      get label(): string {
        return 'from-getter';
      }
    }
    const value = sensitiveMapping('sensitive', 'text', 'email', new Options()).fromDriver(CANARY);
    expect(value.label).toBe('from-getter');
  });
});
