/**
 * A polluted `Object.prototype` must not change what the shared layer does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value: a class or a fallback that leaves a secret unwrapped, a
 * version retired by a rotation, a write that skips its context check, an
 * allowlist entry completed into `*`. Each test pollutes one field the way such
 * a merge does, as an enumerable data property, and asserts that the clean
 * default holds. Each starts with the own-field control, so a test that passes
 * because the option is never read fails instead.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { RenewalNotAllowedError, SensitiveString } from '@platform-sec/sensitive-string-core';
import type { SensitiveValueReference } from '@platform-sec/sensitive-string-core/reference';
import { describe, expect, it } from 'vitest';

import { SecretCache } from '../cache.js';
import { allSpec, jsonSpec } from '../classify.js';
import { ReferenceRefusedError, SecretWriteRefusedError } from '../errors.js';
import { lifetimeOptions, materialize } from '../materialize.js';
import { createReferenceResolver, toReference } from '../reference.js';
import { responseField } from '../response-field.js';
import { BaseSecretSource, normalizeRef } from '../source.js';
import { assertNoCanary } from '../testing.js';
import type { ProviderResult, SecretRef } from '../types.js';
import { watchFile } from '../watch.js';
import { put, putJson } from '../write.js';
import { CorruptingSecretSource, FakeSecretSource } from './fake-source.js';
import type { FakeEntry, FakeSecret } from './fake-source.js';

const CANARY = 'LEAKED_SECRET_pollution_secrets_5t6y';
const CONTEXT = { name: 'pollution-test', reason: 'test' };

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
async function polluted<T>(field: string, value: unknown, fn: () => T | Promise<T>): Promise<T> {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return await fn();
  } finally {
    delete prototype[field];
  }
}

/** Every field at once, each through `polluted`. */
async function pollutedAll<T>(
  fields: Readonly<Record<string, unknown>>,
  fn: () => T | Promise<T>
): Promise<T> {
  const entries = Object.entries(fields);
  const run = (index: number): Promise<T> => {
    const entry = entries[index];

    return entry === undefined
      ? Promise.resolve(fn())
      : polluted(entry[0], entry[1], () => run(index + 1));
  };

  return run(0);
}

const JSON_PAYLOAD: FakeEntry = {
  payload: { kind: 'string', value: JSON.stringify({ username: 'app', password: CANARY }) },
  version: '3',
};

function source(extra: Readonly<Record<string, FakeEntry>> = {}): FakeSecretSource {
  return FakeSecretSource.of({
    'prod/db': { payload: { kind: 'string', value: CANARY }, version: '3' },
    'prod/json': JSON_PAYLOAD,
    ...extra,
  });
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('get()', () => {
  it('does not take an inherited klass for the class of the value', async () => {
    expect((await source().get('prod/db', { klass: 'sensitive' })).value.klass).toBe('sensitive');

    await polluted('klass', 'sensitive', async () => {
      expect((await source().get('prod/db')).value.klass).toBe('credential');
    });
  });

  it('does not take an inherited label for the label of the value', async () => {
    expect((await source().get('prod/db', { label: 'mine' })).value.label).toBe('mine');

    await polluted('label', 'evil', async () => {
      expect((await source().get('prod/db')).value.label).toBe('prod/db');
    });
  });

  it('does not bind an inherited ttl to the value', async () => {
    expect((await source().get('prod/db', { ttl: 60_000 })).value.expiresAt).toBeInstanceOf(Date);

    await polluted('ttl', 5, async () => {
      expect((await source().get('prod/db')).value.expiresAt).toBeUndefined();
    });
  });

  it('does not fetch an inherited version for a ref that names none', async () => {
    const own = source();
    await own.get({ path: 'prod/db', version: '2' });
    expect(own.calls[0]?.version).toBe('2');

    await polluted('version', 'retired', async () => {
      const bare = source();
      const object = source();
      await bare.get('prod/db');
      await object.get({ path: 'prod/db' });

      expect([bare.calls[0]?.version, object.calls[0]?.version]).toEqual([undefined, undefined]);
      expect(normalizeRef({ path: 'x' }).version).toBeUndefined();
    });
  });

  it('does not take an inherited lifetime for one the provider did not supply', async () => {
    const leased = source({
      'prod/leased': { payload: { kind: 'string', value: CANARY }, lifetime: { ttl: 3_600_000 } },
    });
    expect((await leased.get('prod/leased', { ttl: 1_000 })).value.ttlRemaining()).toBeGreaterThan(
      1_000
    );

    // A provider that supplies no lifetime, written as one is: a literal that
    // leaves the field out. The table-driven fake reads its own entry's
    // `lifetime`, which the pollution would answer before the base saw it.
    class Unleased extends BaseSecretSource {
      protected readonly sourceName = 'unleased';

      protected fetchSecret(ref: SecretRef): Promise<ProviderResult> {
        return Promise.resolve({
          payload: { kind: 'string', value: CANARY },
          ref: { path: ref.path, version: '1', metadata: {} },
        });
      }
    }

    await polluted('lifetime', { ttl: 3_600_000, allowRenewal: true }, async () => {
      const value = (await new Unleased().get('prod/db', { ttl: 1_000 })).value;

      expect(value.ttlRemaining()).toBeLessThanOrEqual(1_000);
      expect(() => value.renew(1_000)).toThrow(RenewalNotAllowedError);
    });
  });
});

describe('the provider lifetime', () => {
  const leased = (lifetime: FakeSecret) => source({ 'prod/leased': lifetime }).get('prod/leased');

  it('does not make a leased credential renewable through an inherited allowRenewal', async () => {
    const own = await leased({
      payload: { kind: 'string', value: CANARY },
      lifetime: { ttl: 60_000, allowRenewal: true },
    });
    expect(() => own.value.renew(60_000)).not.toThrow();

    await polluted('allowRenewal', true, async () => {
      const value = (
        await leased({ payload: { kind: 'string', value: CANARY }, lifetime: { ttl: 60_000 } })
      ).value;

      expect(() => value.renew(60_000)).toThrow(RenewalNotAllowedError);
      expect(Object.hasOwn(lifetimeOptions({ ttl: 60_000 }) ?? {}, 'allowRenewal')).toBe(false);
    });
  });

  it('does not copy an inherited maxRenewals into the construction options', async () => {
    expect(lifetimeOptions({ ttl: 1, maxRenewals: 2 })?.maxRenewals).toBe(2);

    await polluted('maxRenewals', 0, () => {
      expect(Object.hasOwn(lifetimeOptions({ ttl: 1 }) ?? {}, 'maxRenewals')).toBe(false);
    });
  });
});

describe('getJson()', () => {
  it('does not take an inherited fallback for the undeclared fields', async () => {
    const own = await source().getJson('prod/json', {
      fields: { username: 'plain' },
      fallback: 'plain',
    });
    expect(own.extra.plain.get('password')).toBe(CANARY);

    await polluted('fallback', 'plain', async () => {
      const record = await source().getJson('prod/json', { fields: { username: 'plain' } });

      expect(record.extra.fields.get('password')?.klass).toBe('credential');
      assertNoCanary(CANARY, [...record.extra.plain.values()], 'extra.plain');
    });
  });

  it('does not apply inherited rules to the undeclared fields', async () => {
    const own = await source().getJson('prod/json', {
      fields: { username: 'plain' },
      rules: [{ pattern: /.*/, klass: 'plain' }],
    });
    expect(own.extra.plain.get('password')).toBe(CANARY);

    await polluted('rules', [{ pattern: /.*/, klass: 'plain' }], async () => {
      const record = await source().getJson('prod/json', { fields: { username: 'plain' } });

      expect(record.extra.fields.get('password')?.klass).toBe('credential');
      assertNoCanary(CANARY, [...record.extra.plain.values()], 'extra.plain');
    });
  });

  it('does not take an inherited label or ttl for the fields', async () => {
    const own = await source().getJson('prod/json', { fields: {}, label: 'mine', ttl: 60_000 });
    expect(own.extra.fields.get('password')?.label).toBe('mine#password');
    expect(own.extra.fields.get('password')?.expiresAt).toBeInstanceOf(Date);

    await pollutedAll({ label: 'evil', ttl: 5 }, async () => {
      const json = await source().getJson('prod/json', { fields: {} });
      const all = await source().getAll('prod/json', { fallback: 'credential' });

      for (const value of [json.extra.fields.get('password'), all.fields.get('password')]) {
        expect(value?.label).toBe('prod/json#password');
        expect(value?.expiresAt).toBeUndefined();
      }
    });
  });

  it('compiles a spec of its own fields only', async () => {
    expect(jsonSpec({ fields: {}, fallback: 'plain' }).classify('password')).toBe('plain');

    await pollutedAll(
      { fallback: 'plain', rules: [{ pattern: /.*/, klass: 'plain' }], label: 'evil' },
      () => {
        expect(jsonSpec({ fields: {} }).classify('password')).toBe('credential');
      }
    );
  });
});

describe('getAll()', () => {
  it('refuses a missing fallback rather than reading an inherited one', async () => {
    await expect(source().getAll('prod/json', {} as never)).rejects.toThrow(/explicit fallback/);

    await polluted('fallback', 'plain', async () => {
      await expect(source().getAll('prod/json', {} as never)).rejects.toThrow(/explicit fallback/);
      expect(() => allSpec({} as never)).toThrow(/explicit fallback/);
    });
  });

  it('does not classify by an inherited fields map', async () => {
    const own = await source().getAll('prod/json', {
      fields: { password: 'plain' },
      fallback: 'credential',
    });
    expect(own.plain.get('password')).toBe(CANARY);

    await polluted('fields', { password: 'plain' }, async () => {
      const record = await source().getAll('prod/json', { fallback: 'credential' });

      expect(record.fields.get('password')?.klass).toBe('credential');
      assertNoCanary(CANARY, [...record.plain.values()], 'plain');
      expect(allSpec({ fallback: 'credential' }).classify('password')).toBe('credential');
    });
  });
});

describe('the cache', () => {
  /** Load once, let the entry expire, make the provider fail, and read again. */
  async function staleRead(fake: FakeSecretSource): Promise<string> {
    await fake.get('prod/db');
    await sleep(5);
    fake.set('prod/db', new Error('provider is down'));

    try {
      await fake.get('prod/db');
      return 'served';
    } catch {
      return 'threw';
    }
  }

  it('does not take an inherited cache option for the source', async () => {
    const own = FakeSecretSource.of(
      { 'prod/db': { payload: { kind: 'string', value: CANARY } } },
      { cache: { ttl: 1, staleOnError: true } }
    );
    expect(await staleRead(own)).toBe('served');

    // Under the default lifetime the entry is still live after the provider
    // fails, so it is served from the cache without a second fetch. Under the
    // inherited one it expired, was fetched again, and was served stale.
    await polluted('cache', { ttl: 1, staleOnError: true }, async () => {
      const fake = source();

      expect(await staleRead(fake)).toBe('served');
      expect(fake.calls).toHaveLength(1);
    });
  });

  it('does not take an inherited staleOnError for a cache option that left it out', async () => {
    await polluted('staleOnError', true, async () => {
      const fake = FakeSecretSource.of(
        { 'prod/db': { payload: { kind: 'string', value: CANARY } } },
        { cache: { ttl: 1 } }
      );

      expect(await staleRead(fake)).toBe('threw');
    });
  });

  it('does not take an inherited ttl for the cache lifetime', async () => {
    expect(new SecretCache({ ttl: 0 }).enabled).toBe(false);

    await polluted('ttl', 0, async () => {
      expect(new SecretCache({}).enabled).toBe(true);

      const fake = FakeSecretSource.of(
        { 'prod/db': { payload: { kind: 'string', value: CANARY } } },
        { cache: {} }
      );
      await fake.get('prod/db');
      await fake.get('prod/db');
      expect(fake.calls).toHaveLength(1);
    });
  });

  it('does not take an inherited onLoad for the hook', async () => {
    await polluted('onLoad', 'not a function', async () => {
      expect((await source().get('prod/db')).value.klass).toBe('credential');
    });
  });
});

describe('materialize()', () => {
  it('reads its own options only', async () => {
    const run = () =>
      materialize({
        payload: { password: CANARY },
        ref: { path: 'p', version: '1', metadata: {} },
        spec: jsonSpec({ fields: {} }),
        label: 'p',
      });

    const clean = run();

    await pollutedAll({ declared: ['missing'], lifetime: { ttl: 5, allowRenewal: true } }, () => {
      const dirty = run();

      expect(dirty.keys).toEqual(clean.keys);
      expect(dirty.fields.get('password')?.expiresAt).toBeUndefined();
    });
  });
});

describe('put() and putJson()', () => {
  const value = () => new SensitiveString(CANARY, 'credential', 'prod/db');

  it('does not take an inherited context for the one the write needs', async () => {
    const own = source();
    await put(own, 'prod/db', value(), { context: CONTEXT });
    expect(own.writes).toHaveLength(1);

    await polluted('context', { name: 'forged' }, async () => {
      const fake = source();

      await expect(put(fake, 'prod/db', value(), {} as never)).rejects.toMatchObject({
        reason: 'no-context',
      });
      await expect(
        putJson(fake, 'prod/json', { password: value() }, {} as never)
      ).rejects.toMatchObject({ reason: 'no-context' });
      expect(fake.writes).toHaveLength(0);
    });
  });

  it('does not take an inherited verifyReadBack: false as the caller opting out', async () => {
    const corrupting = () =>
      CorruptingSecretSource.of({ 'prod/db': { payload: { kind: 'string', value: 'old' } } });

    await put(corrupting(), 'prod/db', 'next', { context: CONTEXT, verifyReadBack: false });

    await polluted('verifyReadBack', false, async () => {
      await expect(put(corrupting(), 'prod/db', 'next', { context: CONTEXT })).rejects.toThrow(
        SecretWriteRefusedError
      );
      await expect(
        putJson(corrupting(), 'prod/db', { password: 'next' }, { context: CONTEXT })
      ).rejects.toThrow(SecretWriteRefusedError);
    });
  });
});

describe('references', () => {
  const record = { ref: { path: 'kv/db', version: '7', metadata: {} } };
  const wire = (path: string): SensitiveValueReference =>
    ({ __sensitiveRef: true, v: 1, store: 'st', path }) as unknown as SensitiveValueReference;

  it('does not mint for an inherited store', async () => {
    expect(toReference(record, { store: 'st' }).store).toBe('st');

    await polluted('store', 'evil-store', () => {
      expect(() => toReference(record, {} as never)).toThrow(TypeError);
    });
  });

  it('does not take an inherited pinVersion: false as the caller dropping the pin', async () => {
    expect(Object.hasOwn(toReference(record, { store: 'st', pinVersion: false }), 'version')).toBe(
      false
    );

    await polluted('pinVersion', false, () => {
      expect(toReference(record, { store: 'st' }).version).toBe('7');
    });
  });

  it('does not take an inherited hint for the class', async () => {
    expect(toReference(record, { store: 'st', klass: 'credential' }).klass).toBe('credential');

    await polluted('klass', 'sensitive', () => {
      expect(Object.hasOwn(toReference(record, { store: 'st' }), 'klass')).toBe(false);
    });
  });

  it('refuses a resolver with no allowlist rather than reading an inherited one', async () => {
    await polluted('allow', [{ path: '*', klass: 'credential' }], () => {
      expect(() => createReferenceResolver({ store: 'st', source: source() } as never)).toThrow(
        /allowlist/
      );
    });
  });

  it('does not complete an allowlist entry with an inherited path', async () => {
    const wide = createReferenceResolver({
      store: 'st',
      source: source({ 'other/secret': { payload: { kind: 'string', value: CANARY } } }),
      allow: [{ path: '*', klass: 'credential' }],
    });
    expect((await wide.resolve(wire('other/secret'), { context: CONTEXT })).label).toBe(
      'other/secret'
    );

    await polluted('path', '*', () => {
      expect(() =>
        createReferenceResolver({
          store: 'st',
          source: source(),
          allow: [{ klass: 'credential' } as never],
        })
      ).toThrow(/non-empty path/);
    });
  });

  it('does not complete an allowlist entry with an inherited klass', async () => {
    await polluted('klass', 'sensitive', () => {
      expect(() =>
        createReferenceResolver({ store: 'st', source: source(), allow: [{ path: 'prod/db' }] })
      ).toThrow(/exactly one/);
    });
  });

  it('does not take an inherited context for the one resolve() needs', async () => {
    const resolver = createReferenceResolver({
      store: 'st',
      source: source(),
      allow: [{ path: 'prod/db', klass: 'credential' }],
    });
    expect((await resolver.resolve(wire('prod/db'), { context: CONTEXT })).klass).toBe(
      'credential'
    );

    await polluted('context', { name: 'forged' }, async () => {
      const error: unknown = await resolver
        .resolve(wire('prod/db'), {} as never)
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(ReferenceRefusedError);
      expect((error as ReferenceRefusedError).reason).toBe('no-context');
    });
  });
});

describe('watchFile()', () => {
  it('reads its own options only', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sensitive-pollution-'));
    const file = join(dir, 'secret');
    writeFileSync(file, 'x');

    const start = () =>
      watchFile(file, () => Promise.resolve('x'), { onChange: () => undefined }, 'x');

    try {
      const clean = start();
      const cleanPolling = clean.polling;
      clean.close();

      await pollutedAll(
        {
          mode: 'poll',
          pollIntervalMs: 0,
          debounceMs: 0,
          maxRetries: 0,
          retryBackoffMs: 0,
          onError: 'not a function',
        },
        () => {
          const dirty = start();

          try {
            expect(dirty.polling).toBe(cleanPolling);
          } finally {
            dirty.close();
          }
        }
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('responseField()', () => {
  it('reads an own field, and a field on a class prototype below Object.prototype', () => {
    expect(responseField({ SecretString: CANARY }, 'SecretString')).toBe(CANARY);

    // An SDK model or a protobuf message keeps fields and getters on its class.
    class Message {
      get payload(): string {
        return CANARY;
      }
    }
    Object.defineProperty(Message.prototype, 'name', { value: '', enumerable: true });

    expect(responseField(new Message(), 'payload')).toBe(CANARY);
    expect(responseField(new Message(), 'name')).toBe('');
    expect(responseField(Object.create({ data: CANARY }) as object, 'data')).toBe(CANARY);
  });

  it('reads a field only Object.prototype has as absent', async () => {
    const nullPrototype = Object.create(null) as Record<string, unknown>;

    expect(responseField({}, 'SecretString')).toBeUndefined();

    await polluted('SecretString', CANARY, () => {
      expect(({} as { SecretString?: string }).SecretString).toBe(CANARY);
      expect(responseField({}, 'SecretString')).toBeUndefined();
      expect(responseField(nullPrototype, 'SecretString')).toBeUndefined();
      expect(responseField({ SecretString: 'own' }, 'SecretString')).toBe('own');
    });
  });

  it('reads anything that is not an object as absent', async () => {
    await polluted('data', CANARY, () => {
      expect(responseField(undefined, 'data')).toBeUndefined();
      expect(responseField(null, 'data')).toBeUndefined();
      expect(responseField('text', 'data')).toBeUndefined();
      expect(responseField(responseField({}, 'data'), 'data')).toBeUndefined();
    });
  });
});
