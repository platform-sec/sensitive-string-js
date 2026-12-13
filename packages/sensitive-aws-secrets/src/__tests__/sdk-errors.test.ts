import { createServer } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  InvalidRequestException,
  SecretsManagerClient,
  SecretsManagerServiceException,
} from '@aws-sdk/client-secrets-manager';
import { errorText } from '@platform-sec/sensitive-string-secrets/testing';

import { AwsSecretSource } from '../source.js';
import { FakeSecretsManager, getResponse, source } from './fake-client.js';

/**
 * An SDK error does not carry the response it was raised on past
 * `fetchSecret`.
 *
 * Measured on `@aws-sdk/client-secrets-manager` 3.1164.0 against a local
 * endpoint: a 200 whose body fails to deserialize throws an error with a
 * non-enumerable `$response` whose stream holds the collected body, which on a
 * successful read is the secret, and a body that is not JSON puts its first ten
 * characters into the message. Unmodeled fields of an error document are
 * copied onto the exception. The fakes below take that shape; the last block
 * drives the real client.
 */

const CANARY = 'LEAKED_SECRET_c5_aws';

/** Every string reachable through own properties, enumerable or not, and through bytes. */
function reachable(value: unknown, seen = new Set<unknown>()): string[] {
  if (typeof value === 'string') {
    return [value];
  }

  if (value === null || typeof value !== 'object' || seen.has(value)) {
    return [];
  }

  seen.add(value);

  if (ArrayBuffer.isView(value)) {
    return [Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('latin1')];
  }

  return Reflect.ownKeys(value).flatMap((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);

    return descriptor !== undefined && 'value' in descriptor
      ? reachable(descriptor.value, seen)
      : [];
  });
}

function assertClean(error: unknown): void {
  expect(errorText(error)).not.toContain(CANARY);
  expect(inspect(error, { showHidden: true, depth: 8 })).not.toContain(CANARY);
  expect(reachable(error).join('\n')).not.toContain(CANARY);
  expect(Object.hasOwn(error as object, '$response')).toBe(false);
}

/** A response, as the SDK hangs it on an error, holding the body bytes. */
function hangResponse(error: Error, body: string): Error {
  Object.defineProperty(error, '$response', {
    value: { statusCode: 200, headers: {}, body: Buffer.from(body) },
  });

  return error;
}

function deserializationError(): Error {
  const error = new SyntaxError(
    `Unexpected token 'L', "${CANARY.slice(0, 10)}"... is not valid JSON\n` +
      `  Deserialization error: to see the raw response, inspect the hidden field ` +
      `{error}.$response on this object.`
  );

  Object.assign(error, { $metadata: { httpStatusCode: 200, requestId: 'req-1' } });

  return hangResponse(error, `${CANARY} is the whole body`);
}

function serviceException(): Error {
  const error = new InvalidRequestException({
    message: 'You can not perform this operation on a secret that is marked for deletion.',
    $metadata: { httpStatusCode: 400, requestId: 'req-2' },
  });

  // An error document's unmodeled field, copied onto the exception.
  Object.assign(error, { detail: CANARY });

  return hangResponse(error, JSON.stringify({ __type: 'InvalidRequestException', detail: CANARY }));
}

async function failure(fake: FakeSecretsManager): Promise<unknown> {
  return source(fake)
    .get('prod/broken')
    .then(
      () => {
        throw new Error('expected the read to fail');
      },
      (error: unknown) => error
    );
}

describe('an SDK error raised on a response', () => {
  it('reaches the caller without the response or a body prefix', async () => {
    const error = await failure(
      FakeSecretsManager.of({ 'prod/broken': { get: deserializationError() } })
    );

    assertClean(error);
    expect(error).toBeInstanceOf(SyntaxError);
    expect((error as Error).message).toMatch(/could not be read \(SyntaxError\)/);
    expect((error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode).toBe(
      200
    );
  });

  it('keeps what a caller catches a service exception on, and drops its unmodeled fields', async () => {
    const error = await failure(
      FakeSecretsManager.of({ 'prod/broken': { get: serviceException() } })
    );

    assertClean(error);
    expect(error).toBeInstanceOf(InvalidRequestException);
    expect(error).toBeInstanceOf(SecretsManagerServiceException);
    expect((error as Error).name).toBe('InvalidRequestException');
    expect((error as Error).message).toBe(
      'You can not perform this operation on a secret that is marked for deletion.'
    );
    expect((error as { $fault?: string }).$fault).toBe('client');
    expect((error as { $metadata?: { requestId?: string } }).$metadata?.requestId).toBe('req-2');
    expect(Object.hasOwn(error as object, 'detail')).toBe(false);
  });

  it('leaves an error raised before any response as it was', async () => {
    const reset = Object.assign(new Error('socket hang up'), {
      name: 'TimeoutError',
      code: 'ECONNRESET',
    });
    const error = await failure(FakeSecretsManager.of({ 'prod/broken': { get: reset } }));

    expect(error).toBe(reset);
  });

  it('still reads an absence as an absence', async () => {
    const absent = hangResponse(
      Object.assign(new Error('Secrets Manager cannot find the specified secret.'), {
        name: 'ResourceNotFoundException',
      }),
      '{}'
    );

    await expect(
      source(FakeSecretsManager.of({ 'prod/broken': { get: absent } })).getOptional('prod/broken')
    ).resolves.toBeNull();
  });

  it('does not touch a read that succeeded', async () => {
    const record = await source(
      FakeSecretsManager.of({
        'prod/ok': { get: getResponse('prod/ok', { SecretString: CANARY }) },
      })
    ).get('prod/ok');

    expect(String(record.value)).not.toContain(CANARY);
  });
});

describe('the real client against a local endpoint', () => {
  let server: Server;
  let endpoint: string;
  const bodies: Record<string, { status: number; body: string }> = {
    'prod/ok': {
      status: 200,
      body: JSON.stringify({ Name: 'prod/ok', VersionId: 'v1', SecretString: CANARY }),
    },
    'prod/nonjson': { status: 200, body: `${CANARY} is not JSON` },
    'prod/truncated': {
      status: 200,
      body: JSON.stringify({ Name: 'prod/truncated', SecretString: `${CANARY}-and-more` }).slice(
        0,
        -12
      ),
    },
    'prod/binary': {
      status: 200,
      body: JSON.stringify({ Name: 'prod/binary', SecretBinary: `!!${CANARY}!!` }),
    },
  };

  beforeAll(async () => {
    server = createServer((request, response) => {
      let text = '';
      request.on('data', (chunk: Buffer) => (text += chunk.toString()));
      request.on('end', () => {
        const id = (JSON.parse(text) as { SecretId: string }).SecretId;
        const reply = bodies[id] ?? { status: 500, body: '{}' };
        response.writeHead(reply.status, {
          connection: 'close',
          'content-type': 'application/x-amz-json-1.1',
        });
        response.end(reply.body);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    endpoint = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it.each(Object.keys(bodies).filter((path) => path !== 'prod/ok'))(
    'throws without the body for %s',
    async (path) => {
      const client = new SecretsManagerClient({
        region: 'us-east-1',
        endpoint,
        credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'example' },
        maxAttempts: 1,
      });
      const error = await new AwsSecretSource({ client, cache: { ttl: 0 } }).get(path).then(
        () => undefined,
        (thrown: unknown) => thrown
      );

      expect(error).toBeInstanceOf(Error);
      assertClean(error);
      expect(errorText(error)).not.toContain(CANARY.slice(0, 10));
      client.destroy();
    }
  );

  /**
   * What the SDK writes to a `logger` the application supplies, which happens
   * before this package sees the response and is pinned rather than fixed: a
   * change in either direction should be noticed and the README updated.
   */
  function capturingClient(lines: string[]): SecretsManagerClient {
    const log = (...args: unknown[]): void => {
      lines.push(inspect(args, { depth: 8 }));
    };

    return new SecretsManagerClient({
      region: 'us-east-1',
      endpoint,
      credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'example' },
      maxAttempts: 1,
      logger: { trace: log, debug: log, info: log, warn: log, error: log },
    });
  }

  it('the SDK logger redacts SecretString on a read that succeeds', async () => {
    const lines: string[] = [];
    const client = capturingClient(lines);

    await new AwsSecretSource({ client, cache: { ttl: 0 } }).get('prod/ok');

    expect(lines.join('\n')).toContain('***SensitiveInformation***');
    expect(lines.join('\n')).not.toContain(CANARY);
    client.destroy();
  });

  it('the SDK logger echoes the first ten characters of a body that is not JSON', async () => {
    const lines: string[] = [];
    const client = capturingClient(lines);

    await new AwsSecretSource({ client, cache: { ttl: 0 } }).get('prod/nonjson').catch(() => {});

    expect(lines.join('\n')).toContain(CANARY.slice(0, 10));
    expect(lines.join('\n')).not.toContain(CANARY);
    client.destroy();
  });
});
