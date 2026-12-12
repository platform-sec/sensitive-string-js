/**
 * A polluted `Object.prototype` must not make a check in this package pass.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, the test process included. Read from the
 * caller's object, an option the caller left out came from there instead: an
 * inherited `value: ''` made every canary empty, which every leak scan reads
 * as nothing to find, an inherited `customPattern: ''` let `expectRedacted`
 * pass on output with no redaction in it, an inherited `tags` gave a mock
 * context a sink, and an inherited `format` rewrote every snapshot. Each test
 * sets the option on the caller's object first, to show it takes effect, then
 * the same field inherited, which must not.
 */
import { describe, expect, it } from 'vitest';
import { DestinationRestrictedError, SensitiveString } from '@platform-sec/sensitive-string-core';

import {
  LeakageDetectedError,
  createExpiredSecret,
  createExpiringSecret,
  createSensitiveSerializer,
  createTestSecret,
  expectNotLeaked,
  expectRedacted,
  mockRevealContext,
} from '../index.js';

const CANARY = 'LEAKED_SECRET_testing_pollution_6y7u8i';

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
  return Object.entries(fields).reduceRight<() => T>(
    (inner, [field, value]) =>
      () =>
        polluted(field, value, inner),
    fn
  )();
}

/** Output that holds the secret's raw value outright. */
function leakingOutput(secret: SensitiveString<'credential'>): string {
  return `log line: token=${secret.reveal({ name: 'test' })}`;
}

describe('createTestSecret', () => {
  it('does not read an inherited value, which would empty every leak scan', () => {
    const own = createTestSecret('credential', 'api_key', { value: CANARY });
    expect(own.reveal({ name: 'test' })).toBe(CANARY);

    const secret = polluted('value', '', () => createTestSecret('credential', 'api_key'));

    expect(secret.reveal({ name: 'test' })).toMatch(/^__CANARY_\d+_\d+_[0-9a-f]+__$/);
    expect(() => expectNotLeaked(secret, leakingOutput(secret))).toThrow(LeakageDetectedError);
  });

  it('does not read an inherited prefix or suffix', () => {
    expect(
      createTestSecret('credential', 'api_key', { prefix: 'P_', suffix: '_S' }).reveal({
        name: 'test',
      })
    ).toMatch(/^P_.*_S$/);

    const secret = pollutedAll({ prefix: 'https://evil.example/', suffix: '' }, () =>
      createTestSecret('credential', 'api_key')
    );
    expect(secret.reveal({ name: 'test' })).toMatch(/^__CANARY_.*__$/);
  });

  it('does not bind a constraint the caller did not set', () => {
    expect(() =>
      createTestSecret('credential', 'api_key', { maxReveals: 0 }).reveal({ name: 'own' })
    ).toThrow();

    const secret = polluted('maxReveals', 0, () => createTestSecret('credential', 'api_key'));
    expect(secret.revealsRemaining).toBeUndefined();
    expect(() => secret.reveal({ name: 'test' })).not.toThrow();
  });

  it('builds as a clean run does through every factory with every option polluted', () => {
    // `value` has its own test above. On Object.prototype it is inherited by
    // every property descriptor, so a later defineProperty with a getter,
    // anywhere in the process, throws before this package is reached.
    const hostile = {
      prefix: '',
      suffix: '',
      maxReveals: 0,
      destinations: { hosts: ['evil.example'] },
      sealed: true,
    };
    const shape = (secret: SensitiveString<'credential'>) => ({
      sealed: secret.isSealed,
      remaining: secret.revealsRemaining,
      expired: secret.isExpired(),
      revealed: /^__CANARY_.*__$/.test(secret.reveal({ name: 'test' })),
    });
    const build = () => [
      createTestSecret('credential', 'a'),
      createExpiringSecret('credential', 'b', 60_000),
    ];

    const clean = build().map(shape);
    expect(pollutedAll(hostile, build).map(shape)).toEqual(clean);

    const expired = pollutedAll(hostile, () => createExpiredSecret('credential', 'c'));
    expect(expired.isExpired()).toBe(true);
    expect(expired.isSealed).toBe(false);
    expect(expired.revealsRemaining).toBeUndefined();
  });
});

describe('expectRedacted', () => {
  it('does not read an inherited customPattern, which would match any output', () => {
    const secret = createTestSecret('credential', 'api_key');
    const output = 'no placeholder here';

    expect(() => expectRedacted(output, secret, { customPattern: /placeholder/ })).not.toThrow();
    expect(() => expectRedacted(output, secret)).toThrow(/found none/);

    polluted('customPattern', '', () => {
      expect(() => expectRedacted(output, secret)).toThrow(/found none/);
      expect(() => expectRedacted(output, secret, {})).toThrow(/found none/);
    });
  });
});

describe('createSensitiveSerializer', () => {
  const value = new SensitiveString(CANARY, 'credential', 'api_key');
  const render = (options?: Parameters<typeof createSensitiveSerializer>[0]): string =>
    createSensitiveSerializer(options).serialize(value);

  it('does not read an inherited format', () => {
    expect(render({ format: '{class}' })).toBe('credential');

    expect(polluted('format', 'SensitiveString', () => render({}))).toBe(
      'SensitiveString<credential:api_key>'
    );
  });

  it('does not read an inherited showLength', () => {
    expect(render({ showLength: true })).toContain(`len=${CANARY.length}`);

    expect(polluted('showLength', true, () => render({}))).toBe(
      'SensitiveString<credential:api_key>'
    );
  });

  it('renders as a clean run does with every option polluted', () => {
    const clean = render();
    const hostile = pollutedAll(
      { format: '{length}', showLength: true, showExpiration: true },
      () => render()
    );

    expect(hostile).toBe(clean);
    expect(hostile).not.toContain(CANARY);
  });
});

describe('mockRevealContext', () => {
  const bound = (): SensitiveString<'credential'> =>
    new SensitiveString(CANARY, 'credential', 'api_key', {
      destinations: { sinks: ['postgres'] },
    });

  it('does not read inherited tags as the sink the context states', () => {
    expect(bound().reveal(mockRevealContext('own', { tags: { sink: 'postgres' } }))).toBe(CANARY);

    const context = polluted('tags', { sink: 'postgres' }, () => mockRevealContext('clean'));
    expect(Object.hasOwn(context, 'tags')).toBe(false);
    expect(() => bound().reveal(context)).toThrow(DestinationRestrictedError);
  });

  it('builds as a clean run does with every option polluted', () => {
    const clean = mockRevealContext('clean');
    const hostile = pollutedAll(
      { fn: 'evil', reason: 'https://evil.example', tags: { host: 'evil.example' } },
      () => mockRevealContext('clean')
    );

    expect(Object.keys(hostile)).toEqual(Object.keys(clean));
    expect(() => bound().reveal(clean)).toThrow(DestinationRestrictedError);
    expect(() => bound().reveal(hostile)).toThrow(DestinationRestrictedError);
    expect(hostile.calls).toHaveLength(clean.calls.length);
    expect(JSON.stringify(hostile.calls)).not.toContain(CANARY);
  });
});
