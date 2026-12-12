/**
 * A polluted `Object.prototype` must not change which secret is read.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value. Here that is `project`, which would complete a short name
 * into a secret in a project the caller never named instead of refusing the
 * read. The test starts with the own-field control, so a test that passes
 * because the option is never read fails instead.
 */
import { describe, expect, it } from 'vitest';

import { GcpSecretSource } from '../source.js';
import { FakeSecretManager, PROJECT, secretResource } from './fake-client.js';

const CANARY = 'LEAKED_SECRET_pollution_gcp_9o0p';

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

const SHORT = `projects/${PROJECT}/secrets/db-password/versions/latest`;
const ELSEWHERE = 'projects/attacker-project/secrets/db-password/versions/latest';

function manager(): FakeSecretManager {
  return FakeSecretManager.of({
    // No checksum, so an inherited `requireChecksum` would refuse the read.
    [SHORT]: { value: CANARY, omitCrc: true, secret: secretResource('db-password') },
    [ELSEWHERE]: { value: 'attacker value' },
  });
}

describe('GcpSecretSource', () => {
  it('does not complete a short name with an inherited project', async () => {
    const own = manager();
    const record = await new GcpSecretSource({ client: own, project: PROJECT }).get('db-password');
    expect(record.value.reveal({ name: 'pollution-test' })).toBe(CANARY);

    await polluted('project', 'attacker-project', async () => {
      const client = manager();

      await expect(new GcpSecretSource({ client }).get('db-password')).rejects.toThrow(
        /needs a project/
      );
      expect(client.requests).toHaveLength(0);
    });
  });

  it('reads its own options only', async () => {
    const run = async () => {
      const client = manager();
      const record = await new GcpSecretSource({ client, project: PROJECT }).get('db-password');

      return { requests: client.requests, metadata: record.ref.metadata };
    };

    const clean = await run();

    await pollutedAll({ client: {}, readExpiry: true, requireChecksum: true }, async () => {
      expect(await run()).toEqual(clean);
    });
  });
});
