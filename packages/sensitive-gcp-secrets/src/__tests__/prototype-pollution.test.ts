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
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { describe, expect, it } from 'vitest';

import { GcpSecretSource } from '../source.js';
import type { GcpSecretsClient } from '../source.js';
import type { AccessResponse, Secret } from '../wire.js';
import { FakeSecretManager, PROJECT, secretResource } from './fake-client.js';

const CANARY = 'LEAKED_SECRET_pollution_gcp_9o0p';
const INHERITED = 'INHERITED_pollution_gcp_value';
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

describe('GcpSecretSource responses', () => {
  const NAME = `projects/${PROJECT}/secrets/db-password/versions/7`;

  /**
   * A client answering with one response built before any pollution, so the
   * response holds exactly the fields written here and nothing a fixture
   * helper read from `Object.prototype`.
   */
  function answering(response: AccessResponse, resource: Secret = {}) {
    const requests: string[] = [];
    const client: GcpSecretsClient = {
      accessSecretVersion: (request) => {
        requests.push(request.name);
        return Promise.resolve([response] as const);
      },
      getSecret: (request) => {
        requests.push(request.name);
        return Promise.resolve([resource] as const);
      },
    };

    return { client, requests };
  }

  const read = (client: GcpSecretsClient, readExpiry = false) =>
    new GcpSecretSource({ client, project: PROJECT, readExpiry });

  it('reads a response with no payload as absent, not as an inherited payload', async () => {
    const own = answering({ name: NAME, payload: { data: Buffer.from(CANARY) } });
    const record = await read(own.client).get('db-password');
    expect(record.value.reveal(CONTEXT)).toBe(CANARY);

    const empty = answering({ name: NAME });
    expect(await read(empty.client).getOptional('db-password')).toBeNull();

    await polluted('payload', { data: Buffer.from(INHERITED) }, async () => {
      expect(await read(empty.client).getOptional('db-password')).toBeNull();
    });
  });

  it('refuses a payload with no data rather than taking inherited bytes', async () => {
    const empty = answering({ name: NAME, payload: {} });
    await expect(read(empty.client).get('db-password')).rejects.toThrow(SecretPayloadError);

    await polluted('data', Buffer.from(INHERITED), async () => {
      const error = await read(empty.client)
        .get('db-password')
        .catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(INHERITED);
    });
  });

  it('does not move an expiry out by an inherited nanos', async () => {
    const seconds = Math.floor(Date.now() / 1_000) + 60;
    const deadline = (nanos?: number) =>
      answering(
        { name: NAME, payload: { data: Buffer.from(CANARY) } },
        { expireTime: nanos === undefined ? { seconds } : { seconds, nanos } }
      );

    const own = await read(deadline(500_000_000).client, true).get('db-password');
    expect(own.value.expiresAt?.getTime()).toBe(seconds * 1_000 + 500);

    // Proto3 JSON leaves `nanos: 0` out, so a whole second has none.
    await polluted('nanos', 1e15, async () => {
      const record = await read(deadline().client, true).get('db-password');

      expect(record.value.expiresAt?.getTime()).toBe(seconds * 1_000);
    });
  });

  it('does not take an expiry from inherited seconds', async () => {
    const at = (expireTime: NonNullable<Secret['expireTime']>) =>
      answering({ name: NAME, payload: { data: Buffer.from(CANARY) } }, { expireTime });
    const future = Math.floor(Date.now() / 1_000) + 3_600;

    const own = await read(at({ seconds: future }).client, true).get('db-password');
    expect(own.value.expiresAt?.getTime()).toBe(future * 1_000);

    await polluted('seconds', future, async () => {
      const record = await read(at({ nanos: 0 }).client, true).get('db-password');

      expect(record.value.expiresAt?.getTime()).toBe(0);
    });
  });

  it('does not describe the secret an inherited resource name points at', async () => {
    const own = answering({ name: NAME, payload: { data: Buffer.from(CANARY) } });
    const record = await read(own.client, true).get('db-password');
    expect(record.ref.version).toBe('7');
    expect(own.requests).toContain(`projects/${PROJECT}/secrets/db-password`);

    const unnamed = answering({ payload: { data: Buffer.from(CANARY) } });

    await polluted('name', 'projects/attacker-project/secrets/other/versions/9', async () => {
      const served = await read(unnamed.client, true).get('db-password');

      expect(served.ref.path).toBe('db-password');
      expect(served.ref.version).toBe('unknown');
      expect(unnamed.requests.some((name) => name.includes('attacker-project'))).toBe(false);
    });
  });
});
