/**
 * A polluted `Object.prototype` must not loosen the validity window.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value. Here that is `honorExpiresOn: false`, which drops the
 * deadline Key Vault set, and `honorNotBefore: false`, which hands out a secret
 * that is not valid yet. Each test starts with the own-field control, so a
 * test that passes because the option is never read fails instead.
 */
import { describe, expect, it } from 'vitest';

import { SecretNotYetValidError } from '../wire.js';
import { FakeSecretClient, source } from './fake-client.js';

const CANARY = 'LEAKED_SECRET_pollution_azure_5g6h';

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

const HOUR = 3_600_000;

function client(properties: { expiresOn?: Date; notBefore?: Date }): FakeSecretClient {
  return FakeSecretClient.of({ 'db-password': { value: CANARY, properties } });
}

describe('AzureSecretSource', () => {
  it('does not take an inherited honorExpiresOn: false as the caller opting out', async () => {
    const expiresOn = new Date(Date.now() + HOUR);
    const own = await source(client({ expiresOn }), { honorExpiresOn: false }).get('db-password');
    expect(own.value.expiresAt).toBeUndefined();

    await polluted('honorExpiresOn', false, async () => {
      const record = await source(client({ expiresOn })).get('db-password');

      expect(record.value.expiresAt?.getTime()).toBe(expiresOn.getTime());
    });
  });

  it('does not take an inherited honorNotBefore: false as the caller opting out', async () => {
    const notBefore = new Date(Date.now() + HOUR);
    const own = await source(client({ notBefore }), { honorNotBefore: false }).get('db-password');
    expect(own.value.reveal({ name: 'pollution-test' })).toBe(CANARY);

    await polluted('honorNotBefore', false, async () => {
      await expect(source(client({ notBefore })).get('db-password')).rejects.toThrow(
        SecretNotYetValidError
      );
    });
  });
});
