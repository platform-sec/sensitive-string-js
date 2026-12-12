/**
 * A polluted `Object.prototype` must not stand in for a setting a consumer
 * left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. The attribution a consumer hands
 * `buildWriteContext`, the options of `touchesClassifiedColumn` and the shape
 * of `sanitizeQueryError` all leave optional members out, and each is read
 * here through a copy of what was set. Each test starts with the own-field
 * control, so a case that never reached the read fails rather than passes.
 */
import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import { buildWriteContext } from '../context.js';
import type { WriteAttribution } from '../context.js';
import { sanitizeQueryError } from '../driver-error.js';
import type { SanitizeShape } from '../driver-error.js';
import { indexClassifiedPaths, touchesClassifiedColumn } from '../statement.js';

const CANARY = 'LEAKED_SECRET_data_pollution_4k8j';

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

describe('buildWriteContext', () => {
  const base: WriteAttribution = { sink: 'drizzle', operation: 'unknown', column: 'token' };

  function boundToPayments(): SensitiveString<'credential'> {
    return new SensitiveString(CANARY, 'credential', 'token', {
      destinations: { sinks: ['payments'] },
    });
  }

  it('does not take an inherited tags object as the tags the consumer set', () => {
    const own = buildWriteContext({ ...base, tags: { sink: 'payments' } });
    expect(boundToPayments().reveal(own)).toBe(CANARY);

    polluted('tags', { sink: 'payments' }, () => {
      const context = buildWriteContext(base);
      expect(context.tags?.['sink']).toBe('drizzle');
      expect(() => boundToPayments().reveal(context)).toThrow(DestinationRestrictedError);
    });
  });

  it('does not take an inherited reason from an ambient context that states none', () => {
    withRevealContext({ name: 'request', reason: 'own reason' }, () => {
      expect(buildWriteContext(base).reason).toBe('own reason');
    });

    polluted('reason', 'polluted reason', () => {
      withRevealContext({ name: 'request' }, () => {
        expect(buildWriteContext(base).reason).toBe('column write or predicate');
      });
    });
  });

  it('builds the same context with every attribution field polluted', () => {
    const clean = buildWriteContext(base);

    pollutedAll(
      {
        table: 'evil_table',
        klass: 'plain',
        name: 'evil-name',
        reason: 'evil-reason',
        tags: { host: 'evil.example', sink: 'evil' },
      },
      () => {
        const context = buildWriteContext(base);
        expect(context.name).toBe(clean.name);
        expect(context.reason).toBe(clean.reason);
        expect({ ...context.tags }).toEqual({ ...clean.tags });
      }
    );
  });
});

describe('touchesClassifiedColumn', () => {
  const statement = 'select password from users';

  it('does not read an inherited paths index', () => {
    const paths = indexClassifiedPaths([['users.password', 'credential']]);
    expect(touchesClassifiedColumn(statement, { paths })).toBe(true);

    polluted('paths', paths, () => {
      expect(touchesClassifiedColumn(statement, {})).toBe(false);
      expect(touchesClassifiedColumn(statement)).toBe(false);
    });
  });

  it('answers as a clean run with every option polluted', () => {
    const own = {
      classify: (identifier: string) => (identifier === 'secret' ? 'credential' : undefined),
    };
    const clean = touchesClassifiedColumn(statement, own);
    expect(clean).toBe(false);

    pollutedAll({ paths: [['users', ['password']]], columns: ['password'], classify: true }, () => {
      expect(touchesClassifiedColumn(statement, own)).toBe(clean);
      expect(touchesClassifiedColumn(statement, {})).toBe(false);
    });
  });
});

describe('sanitizeQueryError', () => {
  const shape: SanitizeShape = {
    name: 'QueryError',
    parameterKeys: ['params'],
    censor: '[redacted]',
    fallbackMessage: 'query failed',
  };

  function queryError(): Error & { params: unknown[]; code: string } {
    const error = Object.assign(new Error('duplicate key'), { params: [CANARY], code: 'E1' });
    error.name = 'QueryError';
    return error;
  }

  it('does not take an inherited sanitizeMessage as the shape rewriting messages', () => {
    const own = sanitizeQueryError(queryError(), {
      ...shape,
      sanitizeMessage: () => 'rewritten',
    }) as Error;
    expect(own.message).toBe('rewritten');

    polluted('sanitizeMessage', true, () => {
      const error = queryError();
      const out = sanitizeQueryError(error, shape) as typeof error;
      expect(out).toBe(error);
      expect(out.message).toBe('duplicate key');
      expect(out.code).toBe('E1');
      expect(JSON.stringify(out.params)).not.toContain(CANARY);
    });
  });

  it('does not take inherited identifyBy keys as the shape identifying other errors', () => {
    const stranger = (): Error & { params: unknown[] } =>
      Object.assign(new Error('other'), { params: ['kept'] });
    const own = sanitizeQueryError(stranger(), { ...shape, identifyBy: ['params'] }) as {
      params: unknown[];
    };
    expect(own.params).toEqual(['[redacted]']);

    polluted('identifyBy', ['params'], () => {
      const out = sanitizeQueryError(stranger(), shape) as { params: unknown[] };
      expect(out.params).toEqual(['kept']);
    });
  });

  it('sanitizes as a clean run with every optional member polluted', () => {
    const clean = sanitizeQueryError(queryError(), shape) as Error & { params: unknown[] };

    pollutedAll(
      {
        identifyBy: ['message'],
        nestedKeys: ['cause'],
        sanitizeMessage: 0,
        stackMarker: 'at',
        stackWithheld: 'https://evil.example',
      },
      () => {
        const out = sanitizeQueryError(queryError(), shape) as Error & { params: unknown[] };
        expect(out.message).toBe(clean.message);
        expect(out.params).toEqual(clean.params);
        expect(out.stack?.split('\n')[0]).toBe(clean.stack?.split('\n')[0]);
      }
    );
  });
});
