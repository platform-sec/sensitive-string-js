import { generateKeyPairSync } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { errorText } from '@platform-sec/sensitive-string-secrets/testing';
import { SecretsClient } from 'oci-secrets';

import { OciSecretSource } from '../source.js';
import { FakeSecretsClient, source } from './fake-client.js';

/**
 * The package against the real `oci-secrets` client, pointed at a local
 * endpoint.
 *
 * Two things the typed fixtures could not show. The client hands back a
 * bundle's dates as the JSON strings they arrived as, whatever its types say,
 * so a read that called `toISOString()` on one failed before it wrapped
 * anything. And a 200 whose body is not JSON raises a `SyntaxError` carrying
 * the body's first ten characters.
 */

const CANARY = 'LEAKED_SECRET_c5_oci';
const VAULT = 'ocid1.vault.oc1.iad.aaaaexample';

/**
 * oci-common, from where oci-secrets resolves it: it is not a dependency of
 * this package. Located from the working directory rather than from
 * `import.meta.url`, which this package's CommonJS output does not have, as
 * the sops fixtures do: the repository root or the package directory.
 */
const PACKAGE_JSON = [
  join(process.cwd(), 'packages/sensitive-oci-vault/package.json'),
  join(process.cwd(), 'package.json'),
].find((candidate) => existsSync(candidate) && candidate.includes('sensitive-oci-vault'));
const common = createRequire(createRequire(PACKAGE_JSON ?? '').resolve('oci-secrets'))(
  'oci-common'
) as {
  SimpleAuthenticationDetailsProvider: new (...args: unknown[]) => unknown;
  MaxAttemptsTerminationStrategy: new (attempts: number) => unknown;
  Region: { US_ASHBURN_1: unknown };
};

function bundle(content: Record<string, unknown>, fields: Record<string, unknown> = {}): string {
  return JSON.stringify({
    secretId: 'ocid1.vaultsecret.oc1.iad.aaaaexample',
    versionNumber: 4,
    versionName: 'v4',
    timeCreated: '2026-09-01T00:00:00.000Z',
    stages: ['CURRENT', 'LATEST'],
    secretBundleContent: content,
    ...fields,
  });
}

const BODIES: Record<string, string> = {
  ok: bundle(
    { contentType: 'BASE64', content: Buffer.from(CANARY).toString('base64') },
    { timeOfExpiry: '2999-01-01T00:00:00.000Z' }
  ),
  nonjson: `${CANARY} is the whole body`,
  'bad-expiry': bundle(
    { contentType: 'BASE64', content: Buffer.from(CANARY).toString('base64') },
    { timeOfExpiry: 'next tuesday' }
  ),
};

let server: Server;
let client: SecretsClient;

beforeAll(async () => {
  server = createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      const name = new URL(request.url ?? '/', 'http://local').searchParams.get('secretName') ?? '';
      const body = BODIES[name];

      response.writeHead(body === undefined ? 404 : 200, {
        connection: 'close',
        'content-type': 'application/json',
        'opc-request-id': 'req-1',
      });
      response.end(body ?? JSON.stringify({ code: 'NotAuthorizedOrNotFound', message: 'absent' }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const provider = new common.SimpleAuthenticationDetailsProvider(
    'ocid1.tenancy.oc1..aaaaexample',
    'ocid1.user.oc1..aaaaexample',
    '20:3b:97:13:55:1c:00:00:00:00:00:00:00:00:00:00',
    privateKey,
    null,
    common.Region.US_ASHBURN_1
  );

  client = new SecretsClient(
    { authenticationDetailsProvider: provider } as never,
    {
      circuitBreaker: null,
      retryConfiguration: { terminationStrategy: new common.MaxAttemptsTerminationStrategy(1) },
    } as never
  );
  client.endpoint = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  client.close();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function oci(): OciSecretSource {
  return new OciSecretSource({ client, vaultId: VAULT, cache: { ttl: 0 } });
}

describe('a bundle as the real client returns it', () => {
  it('is read, with its string dates taken as dates', async () => {
    const record = await oci().get('ok');

    expect(record.value).toBeInstanceOf(SensitiveString);
    expect(String(record.value)).not.toContain(CANARY);
    expect(record.ref.metadata['createdAt']).toBe('2026-09-01T00:00:00.000Z');
    expect(record.value.expiresAt?.toISOString()).toBe('2999-01-01T00:00:00.000Z');
  });

  it('is refused when its expiry does not parse, rather than read with none', async () => {
    const failure = await oci()
      .get('bad-expiry')
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(SecretPayloadError);
    expect(errorText(failure)).not.toContain('next tuesday');
    expect(errorText(failure)).not.toContain(CANARY);
  });

  it('fails a body that is not JSON without quoting it', async () => {
    const failure = await oci()
      .get('nonjson')
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(SyntaxError);
    expect(errorText(failure)).not.toContain(CANARY.slice(0, 10));
    expect(Object.hasOwn(failure as object, 'cause')).toBe(false);
  });
});

describe('a content type that is not a name', () => {
  it('is not quoted in the refusal, since a malformed bundle may hold the secret there', async () => {
    const failure = await source(
      FakeSecretsClient.of({ swapped: { value: 'x', contentType: CANARY } })
    )
      .get('swapped')
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(SecretPayloadError);
    expect(errorText(failure)).not.toContain(CANARY);
  });

  it('is still named when it looks like one', async () => {
    const failure = await source(
      FakeSecretsClient.of({ text: { value: 'x', contentType: 'PLAINTEXT' } })
    )
      .get('text')
      .catch((error: unknown) => error);

    expect((failure as Error).message).toContain("'PLAINTEXT'");
  });
});
