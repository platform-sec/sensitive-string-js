import { inspect } from 'node:util';

import { describe, expect, it } from 'vitest';
import { SecretClient } from '@azure/keyvault-secrets';
import { errorText } from '@platform-sec/sensitive-string-secrets/testing';

import { AzureSecretSource } from '../source.js';
import { FakeSecretClient, azureError } from './fake-client.js';

/**
 * A `RestError` does not carry the response or the request it was raised on
 * past `fetchSecret`.
 *
 * Measured on `@azure/keyvault-secrets` 4.12.0 against a local vault: a 200
 * whose body is not JSON, or is cut short, raises a `PARSE_ERROR` whose message
 * ends with the whole body, and every `RestError` keeps the response (with
 * `bodyAsText`), the parsed error document as `details`, and the request with
 * the access token in its `authorization` header. The fakes take that shape;
 * the last block drives the real client through an `httpClient` that answers
 * without a network.
 */

const CANARY = 'LEAKED_SECRET_c5_azure';
const TOKEN = 'eyJ0eXAiOi_vault_access_token';

/** Every string reachable through own properties, enumerable or not. */
function reachable(value: unknown, seen = new Set<unknown>()): string[] {
  if (typeof value === 'string') {
    return [value];
  }

  if (value === null || typeof value !== 'object' || seen.has(value)) {
    return [];
  }

  seen.add(value);

  return Reflect.ownKeys(value).flatMap((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);

    return descriptor !== undefined && 'value' in descriptor
      ? reachable(descriptor.value, seen)
      : [];
  });
}

function assertClean(error: unknown): void {
  for (const secret of [CANARY, TOKEN]) {
    expect(errorText(error)).not.toContain(secret);
    expect(inspect(error, { showHidden: true, depth: 8 })).not.toContain(secret);
    expect(reachable(error).join('\n')).not.toContain(secret);
  }

  for (const key of ['request', 'response', 'details']) {
    expect(Object.hasOwn(error as object, key)).toBe(false);
  }
}

/** A `RestError`'s carriers, as the SDK sets them. */
function carrying(error: Error, status: number, body: string): Error {
  Object.defineProperty(error, 'response', {
    value: { status, bodyAsText: body, headers: {} },
  });
  Object.defineProperty(error, 'request', {
    value: { url: 'https://contoso.vault.azure.net/secrets/x', headers: { authorization: TOKEN } },
  });

  return Object.assign(error, { details: { error: { detail: CANARY } } });
}

async function failure(fake: FakeSecretClient | SecretClient, name = 'broken'): Promise<unknown> {
  return new AzureSecretSource({ client: fake, cache: { ttl: 0 } }).get(name).then(
    () => {
      throw new Error('expected the read to fail');
    },
    (error: unknown) => error
  );
}

describe('a RestError raised on a response', () => {
  it('reaches the caller without the body, the response or the request', async () => {
    const body = JSON.stringify({ value: CANARY }).slice(0, -3);
    const parse = carrying(
      azureError(
        200,
        'PARSE_ERROR',
        `Error "SyntaxError: Unterminated string in JSON at position 12" occurred while ` +
          `parsing the response body - ${body}.`
      ),
      200,
      body
    );
    const error = await failure(FakeSecretClient.of({ broken: { error: parse } }));

    assertClean(error);
    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({ name: 'RestError', code: 'PARSE_ERROR', statusCode: 200 });
    expect((error as Error).message).toMatch(/could not be read \(PARSE_ERROR\)/);
  });

  it('keeps a refusal message, the code and the status', async () => {
    const denied = carrying(
      azureError(403, 'Forbidden', 'The user does not have secrets get permission'),
      403,
      JSON.stringify({ error: { code: 'Forbidden', detail: CANARY } })
    );
    const error = await failure(FakeSecretClient.of({ broken: { error: denied } }));

    assertClean(error);
    expect(error).toMatchObject({
      name: 'RestError',
      code: 'Forbidden',
      statusCode: 403,
      message: 'The user does not have secrets get permission',
    });
  });

  it('still reads a 404 as an absence', async () => {
    await expect(
      new AzureSecretSource({ client: FakeSecretClient.of({}), cache: { ttl: 0 } }).getOptional(
        'absent'
      )
    ).resolves.toBeNull();
  });

  it('leaves an error that carries nothing as it was', async () => {
    const plain = new Error('a credential failure');
    const error = await failure(FakeSecretClient.of({ broken: { error: plain } }));

    expect(error).toBe(plain);
  });
});

/** Headers enough for the pipeline, without importing core-rest-pipeline. */
function headers(entries: Record<string, string>): unknown {
  const map = new Map(Object.entries(entries).map(([key, value]) => [key.toLowerCase(), value]));

  return {
    get: (name: string) => map.get(name.toLowerCase()),
    has: (name: string) => map.has(name.toLowerCase()),
    set: (name: string, value: string) => map.set(name.toLowerCase(), value),
    delete: (name: string) => map.delete(name.toLowerCase()),
    toJSON: () => Object.fromEntries(map),
    [Symbol.iterator]: () => map.entries(),
  };
}

describe('the real client', () => {
  function client(body: string): SecretClient {
    return new SecretClient(
      'https://contoso.vault.azure.net',
      {
        getToken: () =>
          Promise.resolve({ token: TOKEN, expiresOnTimestamp: Date.now() + 3_600_000 }),
      },
      {
        disableChallengeResourceVerification: true,
        retryOptions: { maxRetries: 0 },
        httpClient: {
          sendRequest: (request) =>
            Promise.resolve({
              request,
              status: 200,
              headers: headers({ 'content-type': 'application/json' }),
              bodyAsText: body,
            } as never),
        },
      }
    );
  }

  it.each([
    ['a body that is not JSON', `${CANARY} is the whole body`],
    ['a truncated body', JSON.stringify({ value: CANARY, id: 'x' }).slice(0, -8)],
  ])('throws without the secret for %s', async (_name, body) => {
    const error = await failure(client(body), 'payments');

    expect(error).toMatchObject({ name: 'RestError', code: 'PARSE_ERROR' });
    assertClean(error);
    expect(errorText(error)).not.toContain(CANARY.slice(0, 10));
  });
});
