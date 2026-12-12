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
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { describe, expect, it } from 'vitest';

import { OciSecretSource } from '../source.js';
import type { OciSecretsClient } from '../source.js';
import type { SecretBundle } from '../wire.js';
import { FakeSecretsClient, VAULT_ID, bundle } from './fake-client.js';

const CANARY = 'LEAKED_SECRET_pollution_oci_1z2x';
const INHERITED = 'INHERITED_pollution_oci_value';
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

describe('OciSecretSource responses', () => {
  /**
   * A client answering with one response built before any pollution, since
   * the fixture helper reads its own options plainly.
   */
  function answering(response: { secretBundle: SecretBundle }): OciSecretsClient {
    return {
      getSecretBundleByName: () => Promise.resolve(response),
      getSecretBundle: () => Promise.resolve(response),
    };
  }

  const read = (client: OciSecretsClient) =>
    new OciSecretSource({ client, vaultId: VAULT_ID }).get('db-password');

  /** The read under `field` on `Object.prototype`, refused, and not with the inherited value. */
  async function refusedUnder(field: string, value: unknown, client: OciSecretsClient) {
    await expect(read(client)).rejects.toThrow(SecretPayloadError);

    await polluted(field, value, async () => {
      const error = await read(client).catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(INHERITED);
    });
  }

  const inheritedContent = {
    contentType: 'BASE64',
    content: Buffer.from(INHERITED).toString('base64'),
  };

  it('reads its own bundle content', async () => {
    const record = await read(answering({ secretBundle: bundle({ value: CANARY }) }));

    expect(record.value.reveal({ name: 'pollution-test' })).toBe(CANARY);
  });

  it('refuses a response with no bundle rather than taking an inherited one', async () => {
    await refusedUnder(
      'secretBundle',
      { ...bundle({ value: INHERITED }) },
      answering({} as { secretBundle: SecretBundle })
    );
  });

  it('refuses a bundle with no content rather than taking inherited content', async () => {
    await refusedUnder(
      'secretBundleContent',
      inheritedContent,
      answering({ secretBundle: bundle({ value: CANARY, omitContent: true }) })
    );
  });

  it('refuses a BASE64 bundle carrying no content rather than inherited content', async () => {
    const empty = bundle({ value: CANARY });
    const withoutContent = { ...empty, secretBundleContent: { contentType: 'BASE64' } };

    await refusedUnder(
      'content',
      inheritedContent.content,
      answering({ secretBundle: withoutContent })
    );
  });

  it('refuses content with no type rather than decoding it under an inherited BASE64', async () => {
    const own = bundle({ value: CANARY });
    const untyped = {
      ...own,
      secretBundleContent: { content: Buffer.from(CANARY).toString('base64') },
    };

    await expect(read(answering({ secretBundle: untyped as SecretBundle }))).rejects.toThrow(
      SecretPayloadError
    );

    await polluted('contentType', 'BASE64', async () => {
      const error = await read(answering({ secretBundle: untyped as SecretBundle })).catch(
        (caught: unknown) => caught
      );

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(CANARY);
    });
  });
});
