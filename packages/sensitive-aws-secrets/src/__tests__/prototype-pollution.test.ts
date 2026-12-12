/**
 * A polluted `Object.prototype` must not change what the source reads.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value. None of this source's own options decides where the
 * secret goes or how it is classified, so the test pollutes every one of them
 * at once and asserts the result matches a clean run.
 */
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { describe, expect, it } from 'vitest';

import { FakeSecretsManager, getResponse, describeResponse } from './fake-client.js';
import { AwsSecretSource } from '../source.js';

const CANARY = 'LEAKED_SECRET_pollution_aws_7y8u';
const INHERITED = 'INHERITED_pollution_aws_value';
const CONTEXT = { name: 'pollution-test' };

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

describe('AwsSecretSource', () => {
  it('reads its own options only', async () => {
    const run = async () => {
      const client = FakeSecretsManager.of({
        'prod/db': {
          get: getResponse('prod/db', { SecretBinary: Buffer.from(CANARY) }),
          describe: describeResponse('prod/db'),
        },
      });
      const source = new AwsSecretSource({ client, cache: { ttl: 0 } });
      const record = await source.get({ path: 'prod/db', version: 'AWSPREVIOUS' });

      return {
        value: record.value.reveal({ name: 'pollution-test' }),
        metadata: record.ref.metadata,
        commands: client.commands,
      };
    };

    const clean = await run();
    expect(clean.value).toBe(CANARY);

    await pollutedAll(
      {
        client: {},
        readRotation: true,
        binaryEncoding: 'base64',
        versionIs: 'id',
      },
      async () => {
        expect(await run()).toEqual(clean);
      }
    );
  });
});

describe('AwsSecretSource responses', () => {
  const read = async (fields: Parameters<typeof getResponse>[1]) => {
    const client = FakeSecretsManager.of({ 'prod/db': { get: getResponse('prod/db', fields) } });
    const record = await new AwsSecretSource({ client, cache: { ttl: 0 } }).get('prod/db');

    return record.value.reveal(CONTEXT);
  };

  it('reads SecretBinary for a binary secret, not an inherited SecretString', async () => {
    expect(await read({ SecretString: CANARY })).toBe(CANARY);
    expect(await read({ SecretBinary: Buffer.from(CANARY) })).toBe(CANARY);

    await polluted('SecretString', INHERITED, async () => {
      expect(await read({ SecretBinary: Buffer.from(CANARY) })).toBe(CANARY);
    });
  });

  it('refuses a response carrying neither field, whatever SecretBinary is inherited', async () => {
    expect(await read({ SecretBinary: Buffer.from(INHERITED) })).toBe(INHERITED);

    await polluted('SecretBinary', Buffer.from(INHERITED), async () => {
      const error = await read({}).catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(INHERITED);
    });
  });
});
