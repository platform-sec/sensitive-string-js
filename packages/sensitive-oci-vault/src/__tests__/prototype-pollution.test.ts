/**
 * A polluted `Object.prototype` must not change which secret is read.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value. Here that is `vaultId`, which would resolve a secret name
 * in a vault the caller never named instead of refusing the read. The test
 * starts with the own-field control, so a test that passes because the option
 * is never read fails instead.
 */
import { describe, expect, it } from 'vitest';

import { OciSecretSource } from '../source.js';
import { FakeSecretsClient, VAULT_ID } from './fake-client.js';

const CANARY = 'LEAKED_SECRET_pollution_oci_1z2x';
const ATTACKER_VAULT = 'ocid1.vault.oc1.iad.aaaaaaaaattackervault';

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

describe('OciSecretSource', () => {
  it('does not resolve a secret name in an inherited vault', async () => {
    const own = FakeSecretsClient.of({ 'db-password': { value: CANARY } });
    const record = await new OciSecretSource({ client: own, vaultId: VAULT_ID }).get('db-password');
    expect(record.value.reveal({ name: 'pollution-test' })).toBe(CANARY);
    expect(own.requests[0]?.['vaultId']).toBe(VAULT_ID);

    await polluted('vaultId', ATTACKER_VAULT, async () => {
      const client = FakeSecretsClient.of({ 'db-password': { value: CANARY } });

      await expect(new OciSecretSource({ client }).get('db-password')).rejects.toThrow(
        /needs a vaultId/
      );
      expect(client.requests).toHaveLength(0);
    });
  });
});
