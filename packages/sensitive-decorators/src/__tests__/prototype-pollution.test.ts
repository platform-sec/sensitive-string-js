/**
 * A polluted `Object.prototype` must not reach a decorator's settings.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. `@WithRevealContext` copied the context it was
 * given field by field, so an inherited `tags` became an own field of the
 * context the method ran under, and core's destination binding read it as the
 * sink the method stated. `@Sensitive` spread its options, and a spread copy
 * still inherits, so an inherited `maxReveals` or `ttl` bound every value the
 * field wrapped. Each test sets the field on the caller's object first, to
 * show it takes effect, then the same field inherited, which must not.
 *
 * Decoration happens when the class body is evaluated, so each class is
 * declared inside the polluted call.
 */
import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  type AuditContext,
  type RevealContext,
} from '@platform-sec/sensitive-string-core';

import { Sensitive, WithRevealContext } from '../index.js';

const CANARY = 'LEAKED_SECRET_decorators_pollution_7u8i9o';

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
  const run = entries.reduceRight<() => T>(
    (inner, [field, value]) =>
      () =>
        polluted(field, value, inner),
    fn
  );

  return run();
}

function boundToPostgres(): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_key', {
    destinations: { sinks: ['postgres'] },
  });
}

/** Decorate a method revealing `value` under `context`, and call it. */
function revealUnder(context: Parameters<typeof WithRevealContext>[0]): string {
  const value = boundToPostgres();

  class Repository {
    @WithRevealContext(context)
    write(): string {
      return value.reveal();
    }
  }

  return new Repository().write();
}

describe('@WithRevealContext', () => {
  it('does not read an inherited tags object as the sink the context states', () => {
    expect(revealUnder({ name: 'own', tags: { sink: 'postgres' } })).toBe(CANARY);
    expect(() => revealUnder({ name: 'clean' })).toThrow(DestinationRestrictedError);

    polluted('tags', { sink: 'postgres' }, () => {
      expect(() => revealUnder({ name: 'clean' })).toThrow(DestinationRestrictedError);
    });
  });

  it('does not read an inherited tags object from a factory result', () => {
    expect(revealUnder(() => ({ name: 'own', tags: { sink: 'postgres' } }))).toBe(CANARY);

    polluted('tags', { sink: 'postgres' }, () => {
      expect(() => revealUnder(() => ({ name: 'factory' }))).toThrow(DestinationRestrictedError);
    });
  });

  it('does not read an inherited name as the one a context without one lacks', () => {
    expect(() => revealUnder({ name: 'own', tags: { sink: 'postgres' } })).not.toThrow();
    expect(() => revealUnder({} as RevealContext)).toThrow(/no non-empty 'name'/);

    polluted('name', 'attacker-operation', () => {
      expect(() => revealUnder({} as RevealContext)).toThrow(/no non-empty 'name'/);
    });
  });

  it('audits under the context the caller wrote with every field polluted', () => {
    // No ambient context here: core's createChildContext spreads an ambient
    // context's tags, which is core's read rather than this package's.
    const audited = (): AuditContext[] => {
      const seen: AuditContext[] = [];
      const value = new SensitiveString(CANARY, 'credential', 'api_key');

      class Service {
        @WithRevealContext({
          name: 'decorated',
          auditReveal: (_value, _details, ctx) => seen.push(ctx),
        })
        run(): string {
          return value.reveal();
        }
      }

      new Service().run();
      return seen;
    };

    const clean = audited();
    const hostile = pollutedAll(
      { name: 'evil', reason: 'https://evil.example', tags: { sink: 'evil.example' } },
      audited
    );

    expect(clean).toHaveLength(1);
    expect(hostile).toHaveLength(1);
    expect(Object.hasOwn(hostile[0] ?? {}, 'reason')).toBe(false);
    expect(Object.hasOwn(hostile[0] ?? {}, 'tags')).toBe(false);
    expect(JSON.stringify(hostile)).toBe(JSON.stringify(clean));
    expect(JSON.stringify(hostile)).not.toContain(CANARY);
  });
});

describe('@Sensitive', () => {
  /** Declare a field with `options`, assign the canary, and reveal it twice. */
  function holder(options: Parameters<typeof Sensitive>[2]): SensitiveString<'credential'> {
    class Holder {
      @Sensitive('credential', 'token', options)
      accessor token: string | SensitiveString<'credential'> = CANARY;
    }

    const token = new Holder().token as SensitiveString<'credential'>;
    expect(String(token)).not.toContain(CANARY);
    return token;
  }

  it('does not read an inherited maxReveals', () => {
    expect(() => holder({ maxReveals: 0 }).reveal({ name: 'own' })).toThrow();

    const token = polluted('maxReveals', 0, () => holder({}));
    expect(token.reveal({ name: 'clean' })).toBe(CANARY);
    expect(token.revealsRemaining).toBeUndefined();
  });

  it('does not read an inherited destinations binding', () => {
    expect(() => holder({ destinations: { sinks: ['postgres'] } }).reveal({ name: 'own' })).toThrow(
      DestinationRestrictedError
    );

    const token = polluted('destinations', { sinks: ['postgres'] }, () => holder({}));
    expect(token.reveal({ name: 'clean' })).toBe(CANARY);
  });

  it('wraps as a clean run does with every option polluted', () => {
    const clean = holder({});
    const hostile = pollutedAll(
      { maxReveals: 0, ttl: 1, sealed: true, allowRenewal: true, onReveal: 'evil' },
      () => holder({})
    );

    expect(hostile.isSealed).toBe(clean.isSealed);
    expect(hostile.revealsRemaining).toBe(clean.revealsRemaining);
    expect(hostile.expiresAt).toBe(clean.expiresAt);
    expect(hostile.reveal({ name: 'clean' })).toBe(CANARY);
  });
});
