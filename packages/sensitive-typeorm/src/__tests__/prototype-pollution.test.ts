/**
 * A polluted `Object.prototype` must not stand in for an option the caller
 * left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Before this package read its options through
 * copies of what was set, an inherited `fields` declared a classified column
 * `'plain'` in a specification that named none, an inherited `fallback` let a
 * specification that named none through the check that requires one, an
 * inherited `allowCachedPlaintext` or `allowUnmatchedFields` passed a
 * DataSource `check()` exists to refuse, and an inherited `label`, `name` or
 * `reason` went into every value and audit record a column made. Each test
 * starts with the own-field control, so a case that never reached the read
 * fails rather than passes.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import type { AuditContext } from '@platform-sec/sensitive-string-core';
import { describe, expect, it, vi } from 'vitest';
import { TypeOrmCacheRefusedError, TypeOrmConfigError, TypeOrmDriftError } from '../errors.js';
import { hydrateRawRows } from '../raw.js';
import { defineSchema } from '../schema.js';
import type { DataSourceLike } from '../schema.js';
import { brandOf, resetPlainWriteReports, sensitiveColumn } from '../transformer.js';
import type { DataSchemaSpec, SensitiveTransformer } from '../types.js';

const CANARY = 'LEAKED_SECRET_typeorm_pollution_3e4r';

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
function writeContextOf(transformer: SensitiveTransformer): AuditContext {
  const value = new SensitiveString(CANARY, 'credential');
  const spy = vi.spyOn(value, 'reveal');
  expect(transformer.to(value)).toBe(CANARY);
  return spy.mock.calls[0]?.[0] as AuditContext;
}

/** A DataSource with one `users.token` column carrying `transformer`. */
function dataSource(transformer: unknown, cache?: unknown): DataSourceLike {
  return {
    entityMetadatas: [
      {
        name: 'User',
        tableName: 'users',
        columns: [{ propertyName: 'token', databaseName: 'token', transformer }],
      },
    ],
    options: cache === undefined ? {} : { cache },
  };
}

describe('sensitiveColumn', () => {
  it('does not take an inherited label', () => {
    expect(
      sensitiveColumn('sensitive', { column: 'email', label: 'custom' }).from(CANARY)
    ).toHaveProperty('label', 'custom');

    polluted('label', 'public', () => {
      const value = sensitiveColumn('sensitive', { column: 'email' }).from(CANARY);
      expect(value).toBeInstanceOf(SensitiveString);
      expect((value as SensitiveString).label).toBe('email');
      expect(String(value)).not.toContain(CANARY);
    });
  });

  it('does not take an inherited name into the write context', () => {
    expect(writeContextOf(sensitiveColumn('credential', { name: 'own' })).name).toBe('own');

    polluted('name', 'evil-name', () => {
      expect(writeContextOf(sensitiveColumn('credential', { column: 'token' })).name).toBe(
        'typeorm:token'
      );
    });
  });

  it('does not take an inherited reason into the write context', () => {
    expect(writeContextOf(sensitiveColumn('credential', { reason: 'own' })).reason).toBe('own');

    polluted('reason', 'evil-reason', () => {
      expect(writeContextOf(sensitiveColumn('credential', {})).reason).toBe(
        'column write, predicate or change detection'
      );
    });
  });

  it('does not take an inherited table or column into its path', () => {
    const own = sensitiveColumn('credential', { table: 'users', column: 'token' });
    expect(brandOf(own)?.path).toBe('users.token');

    pollutedAll({ table: 'evil_table', column: 'evil_column' }, () => {
      const transformer = sensitiveColumn('credential', {});
      expect(brandOf(transformer)?.path).toBe('(unnamed column)');
      const ctx = writeContextOf(transformer);
      // Own fields only: the polluted ones are inherited by every object.
      expect(Object.hasOwn(ctx.tags ?? {}, 'table')).toBe(false);
      expect(Object.hasOwn(ctx.tags ?? {}, 'column')).toBe(false);
    });
  });

  it('reads none of its other options from the prototype', () => {
    const run = () => {
      resetPlainWriteReports();
      const transformer = sensitiveColumn('sensitive', { table: 'users', column: 'email' });
      return {
        plainWrite: transformer.to('literal'),
        numberWrite: transformer.to(7),
        wrappedWrite: transformer.to(new SensitiveString(CANARY, 'sensitive')) === CANARY,
      };
    };

    const clean = run();
    expect(clean).toEqual({ plainWrite: 'literal', numberWrite: 7, wrappedWrite: true });

    const hostile = {
      onPlainWrite: 'https://evil.example',
      strictWrites: true,
      strictContext: true,
    };
    expect(pollutedAll(hostile, run)).toEqual(clean);
  });
});

describe('defineSchema', () => {
  const rulesOnly: DataSchemaSpec = {
    rules: [{ pattern: /token/, klass: 'credential' }],
    fallback: 'plain',
  };

  it('does not read an inherited fields map as the specification classifying a column plain', () => {
    const own = defineSchema({ ...rulesOnly, fields: { 'users.token': 'plain' } });
    expect(own.classify('users.token')).toBe('plain');

    polluted('fields', { 'users.token': 'plain' }, () => {
      const schema = defineSchema(rulesOnly);
      expect(schema.classify('users.token')).toBe('credential');
      const [row] = schema.hydrateRaw('users', [{ token: CANARY }]);
      expect(row?.['token']).toBeInstanceOf(SensitiveString);
      expect(JSON.stringify(row)).not.toContain(CANARY);
    });
  });

  it('does not read an inherited fallback as the one the check requires', () => {
    const noFallback = { fields: { 'users.token': 'credential' } } as unknown as DataSchemaSpec;
    expect(() => defineSchema({ ...noFallback, fallback: 'plain' })).not.toThrow();

    polluted('fallback', 'plain', () => {
      expect(() => defineSchema(noFallback)).toThrow(TypeOrmConfigError);
    });
  });

  it('reads none of its other specification fields from the prototype', () => {
    const fieldsOnly: DataSchemaSpec = {
      fields: { 'users.token': 'credential' },
      fallback: 'plain',
    };
    const run = () => {
      const schema = defineSchema(fieldsOnly, {});
      resetPlainWriteReports();
      return {
        token: schema.classify('users.token'),
        other: schema.classify('users.name'),
        plainWrite: schema.column('users.token', {}).to('literal'),
      };
    };

    const clean = run();
    expect(clean).toEqual({ token: 'credential', other: 'plain', plainWrite: 'literal' });

    const hostile = {
      rules: [{ pattern: 'https://evil.example', klass: 'plain' }],
      strictWrites: true,
      strictContext: true,
    };
    expect(pollutedAll(hostile, run)).toEqual(clean);
  });

  it('keeps the defaults and column options a caller sets, getters included', () => {
    const spec: DataSchemaSpec = { fields: { 'users.token': 'credential' }, fallback: 'plain' };

    class Strict {
      get strictWrites(): boolean {
        return true;
      }
    }
    // A spread copies own fields only, so before the copy a getter on a class
    // prototype was dropped here; the copy keeps what the caller's object says.
    expect(() => defineSchema(spec, new Strict()).column('users.token').to('literal')).toThrow();
    expect(() => defineSchema(spec).column('users.token', new Strict()).to('literal')).toThrow();
    expect(defineSchema(spec).column('users.token').to('literal')).toBe('literal');
  });
});

describe('schema.check', () => {
  const spec: DataSchemaSpec = { fields: { 'users.token': 'credential' }, fallback: 'plain' };

  it('does not read an inherited allowCachedPlaintext as a waiver', () => {
    const schema = defineSchema(spec);
    const cached = dataSource(schema.column('users.token'), true);

    expect(() => schema.check(cached, { allowCachedPlaintext: true })).not.toThrow();

    polluted('allowCachedPlaintext', true, () => {
      expect(() => schema.check(cached)).toThrow(TypeOrmCacheRefusedError);
      expect(() => schema.check(cached, {})).toThrow(TypeOrmCacheRefusedError);
    });
  });

  it('does not read an inherited allowUnmatchedFields as a waiver', () => {
    const schema = defineSchema({
      fields: { 'users.token': 'credential', 'users.ssn': 'sensitive' },
      fallback: 'plain',
    });
    const source = dataSource(schema.column('users.token'));

    expect(() => schema.check(source, { allowUnmatchedFields: true })).not.toThrow();

    polluted('allowUnmatchedFields', true, () => {
      expect(() => schema.check(source, {})).toThrow(TypeOrmDriftError);
    });
  });
});

describe('hydrateRawRows', () => {
  const spec: DataSchemaSpec = { fields: { 'users.u_secret': 'credential' }, fallback: 'plain' };

  it('does not strip an inherited aliasPrefix off a classified key', () => {
    const schema = defineSchema(spec);
    // The own-field control: the prefix the caller names moves `u_secret` onto
    // `users.secret`, which the specification leaves plain.
    const [stripped] = hydrateRawRows(schema, 'users', [{ u_secret: CANARY }], {
      aliasPrefix: 'u',
    });
    expect(stripped?.['u_secret']).toBe(CANARY);

    polluted('aliasPrefix', 'u', () => {
      for (const [row] of [
        hydrateRawRows(schema, 'users', [{ u_secret: CANARY }]),
        schema.hydrateRaw('users', [{ u_secret: CANARY }], {}),
      ]) {
        expect(row?.['u_secret']).toBeInstanceOf(SensitiveString);
        expect(JSON.stringify(row)).not.toContain(CANARY);
      }
    });
  });
});
