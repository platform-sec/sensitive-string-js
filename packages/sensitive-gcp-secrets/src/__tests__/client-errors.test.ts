import { createServer } from 'node:http';
import type { Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SecretManagerServiceClient } from '@google-cloud/secret-manager';

import { GcpSecretError } from '../errors.js';
import { GcpSecretSource } from '../source.js';
import { crc32c } from '../crc32c.js';

/**
 * The real Secret Manager client, over its REST transport, against a local
 * server, for the errors it throws.
 *
 * Measured on `@google-cloud/secret-manager` 7.2.0 with google-gax 6.16.0
 * before the source scrubbed them: gax pasted a non-JSON failure body into the
 * error message and kept every failure body under a symbol, and reported a
 * malformed 200 with V8's `SyntaxError` text, which quotes the characters
 * around the fault. Only the transport's authentication is stubbed: the
 * decoding that puts the body into the error is the client's own.
 */

const CANARY = 'LEAKED_SECRET_c5_gcp';
const BASE64 = Buffer.from(CANARY).toString('base64');
const NEEDLES = [
  CANARY,
  // The ten characters V8 quotes from either side of a JSON fault.
  CANARY.slice(0, 10),
  BASE64.replace(/=+$/, ''),
  BASE64.slice(0, 10),
  Buffer.from(CANARY).toString('hex'),
];

function accessBody(name: string): string {
  return JSON.stringify({
    name: `projects/p1/secrets/${name}/versions/7`,
    payload: { data: BASE64, dataCrc32c: String(crc32c(Buffer.from(CANARY))) },
  });
}

function reply(res: ServerResponse, status: number, body: string, type = 'application/json'): void {
  res.writeHead(status, { 'content-type': type });
  res.end(body);
}

const ROUTES: Readonly<Record<string, (res: ServerResponse) => void>> = {
  ok: (res) => reply(res, 200, accessBody('ok')),
  // A proxy in front of the API, answering with a page that quotes the response.
  'proxy-500': (res) =>
    reply(res, 500, `<html>upstream sent ${accessBody('x')}</html>`, 'text/html'),
  // The response itself, with a failure status.
  'json-502': (res) => reply(res, 502, accessBody('json-502')),
  // A 200 whose JSON breaks right at the payload, so V8 quotes it.
  malformed: (res) =>
    reply(
      res,
      200,
      `{"name":"projects/p1/secrets/malformed/versions/7","payload":{"data":${CANARY}}}`
    ),
  denied: (res) =>
    reply(
      res,
      403,
      JSON.stringify({
        error: { code: 403, message: `denied: ${CANARY}`, status: 'PERMISSION_DENIED' },
      })
    ),
  missing: (res) =>
    reply(res, 404, JSON.stringify({ error: { code: 404, message: 'gone', status: 'NOT_FOUND' } })),
};

let server: Server;
let client: SecretManagerServiceClient;
let source: GcpSecretSource;

beforeAll(async () => {
  server = createServer((req, res) => {
    const name = (req.url ?? '').split('/')[5] ?? '';
    const route = ROUTES[name];

    if (route === undefined) {
      reply(res, 404, '{}');

      return;
    }

    route(res);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  // What the REST transport calls on its auth client: `fetch` with a standard
  // `Response`, and request headers. No credential is involved.
  const authClient = {
    universeDomain: 'googleapis.com',
    getRequestHeaders: () => Promise.resolve(new Headers()),
    fetch: (url: string, init: RequestInit) =>
      globalThis.fetch(url, {
        method: init.method ?? 'GET',
        headers: init.headers ?? {},
        signal: init.signal ?? null,
      }),
  };

  client = new SecretManagerServiceClient({
    fallback: true,
    protocol: 'http',
    apiEndpoint: '127.0.0.1',
    port,
    authClient: authClient as never,
    projectId: 'p1',
    clientConfig: {
      interfaces: {
        'google.cloud.secretmanager.v1.SecretManagerService': {
          methods: {
            AccessSecretVersion: {
              timeout_millis: 500,
              retry_codes_name: 'non_idempotent',
              retry_params_name: 'default',
            },
          },
        },
      },
    },
  });

  source = new GcpSecretSource({ client, project: 'p1', cache: { ttl: 0 } });
});

afterAll(async () => {
  await client.close();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

/**
 * Every string an error holds: message, stack, and every own property,
 * enumerable or not, symbol-keyed too, at any depth. gax keeps the raw body
 * under a symbol, which neither `JSON.stringify` nor `Object.entries` sees.
 */
function everyString(value: unknown, seen = new Set<unknown>()): string[] {
  if (typeof value === 'string') {
    return [value];
  }

  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) {
    return [];
  }

  if (seen.has(value)) {
    return [];
  }

  seen.add(value);

  const found: string[] = [];

  if (value instanceof Error) {
    found.push(value.message, value.stack ?? '');
  }

  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);

    found.push(String(key), ...everyString(descriptor?.value, seen));
  }

  return found;
}

async function failure(name: string): Promise<unknown> {
  return source.get(name).then(
    () => {
      throw new Error(`expected '${name}' to fail`);
    },
    (error: unknown) => error
  );
}

function expectNoCanary(error: unknown): void {
  const text = everyString(error).join('\n');

  for (const needle of NEEDLES) {
    expect(text).not.toContain(needle);
  }
}

describe('a Secret Manager failure over the REST transport', () => {
  it('reads a secret from the same server, so the failures below are the client', async () => {
    const record = await source.get('ok');

    expect(record.value.klass).toBe('credential');
  });

  it('does not carry a proxy page quoting the response into the error', async () => {
    const error = await failure('proxy-500');

    expect(error).toBeInstanceOf(GcpSecretError);
    expect(error).toMatchObject({ code: 13, httpStatusCode: 500, path: 'proxy-500' });
    expect((error as Error).cause).toBeUndefined();
    expectNoCanary(error);
  });

  it('does not carry a response sent with a failure status into the error', async () => {
    const error = await failure('json-502');

    expect(error).toMatchObject({ name: 'GcpSecretError', httpStatusCode: 502 });
    expectNoCanary(error);
  });

  it('does not carry the text V8 quotes from a malformed 200 into the error', async () => {
    const error = await failure('malformed');

    expect(error).toBeInstanceOf(GcpSecretError);
    expectNoCanary(error);
  });

  it('keeps the status of a denial and drops the text the server wrote', async () => {
    const error = await failure('denied');

    expect(error).toMatchObject({ code: 7, httpStatusCode: 403 });
    expect((error as Error).message).toMatch(/PERMISSION_DENIED/);
    expectNoCanary(error);
  });

  it('still reports NOT_FOUND as an absence', async () => {
    expect(await source.getOptional('missing')).toBeNull();
  });
});
