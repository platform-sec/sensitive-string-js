import { createServer } from 'node:http';
import type { Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CoreV1Api, KubeConfig } from '@kubernetes/client-node';

import { K8sApiError } from '../errors.js';
import { K8sSecretSource } from '../source.js';
import { LAST_APPLIED } from '../metadata.js';
import { b64 } from './fake-api.js';

/**
 * The real `@kubernetes/client-node` against a local API server, for the
 * errors it throws.
 *
 * The client answers every status but 200 and 401 with an `ApiException` that
 * quotes the response body in its message and keeps it on `body`, and a 200
 * whose JSON is malformed with a `SyntaxError` quoting the text around the
 * fault. Measured against client-node 2.0.2 before the source scrubbed them: a
 * 500 carrying the Secret put the canary's base64 and the plaintext of its
 * `last-applied-configuration` annotation into the error the source threw.
 * These tests run the client itself, so a client upgrade that changes the
 * error shape is measured rather than assumed.
 */

const CANARY = 'LEAKED_SECRET_c5_k8s';
const NEEDLES = [
  CANARY,
  // The ten characters V8 quotes from either side of a JSON fault.
  CANARY.slice(0, 10),
  b64(CANARY).replace(/=+$/, ''),
  Buffer.from(CANARY).toString('hex'),
];

function secretBody(name: string): string {
  return JSON.stringify({
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: {
      name,
      namespace: 'payments',
      resourceVersion: '7',
      annotations: {
        [LAST_APPLIED]: JSON.stringify({ kind: 'Secret', stringData: { password: CANARY } }),
      },
    },
    data: { password: b64(CANARY) },
  });
}

function reply(res: ServerResponse, status: number, body: string, type = 'application/json'): void {
  res.writeHead(status, { 'content-type': type });
  res.end(body);
}

const ROUTES: Readonly<Record<string, (res: ServerResponse) => void>> = {
  // A proxy or an aggregated API answering with the Secret and a failure status.
  'secret-500': (res) => reply(res, 500, secretBody('secret-500')),
  'secret-502': (res) =>
    reply(res, 502, `bad gateway, upstream sent ${secretBody('x')}`, 'text/plain'),
  // A Status whose message echoes a value, which an admission webhook can write.
  forbidden: (res) =>
    reply(
      res,
      403,
      JSON.stringify({
        kind: 'Status',
        status: 'Failure',
        reason: 'Forbidden',
        message: `secrets "forbidden" is forbidden: ${CANARY}`,
        code: 403,
      })
    ),
  // A 200 whose JSON breaks right at the value, so V8 quotes it.
  malformed: (res) => reply(res, 200, `{"kind":"Secret","data":{"password":${CANARY}}}`),
  missing: (res) =>
    reply(res, 404, JSON.stringify({ kind: 'Status', reason: 'NotFound', code: 404 })),
  ok: (res) => reply(res, 200, secretBody('ok')),
};

let server: Server;
let source: K8sSecretSource;

beforeAll(async () => {
  server = createServer((req, res) => {
    const name = (req.url ?? '').split('?')[0]?.split('/').pop() ?? '';
    const route = ROUTES[name];

    if (route === undefined) {
      reply(res, 404, '{}');

      return;
    }

    route(res);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  const kc = new KubeConfig();
  kc.loadFromOptions({
    clusters: [{ name: 'local', server: `http://127.0.0.1:${String(port)}`, skipTLSVerify: true }],
    users: [{ name: 'reader', token: 'not-a-token' }],
    contexts: [{ name: 'local', cluster: 'local', user: 'reader', namespace: 'payments' }],
    currentContext: 'local',
  });

  source = new K8sSecretSource({
    api: kc.makeApiClient(CoreV1Api),
    namespace: 'payments',
    cache: { ttl: 0 },
  });
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

/**
 * Every string an error holds: message, stack, and every own property,
 * enumerable or not, at any depth. `JSON.stringify` of an `Error` sees none of
 * the properties `ApiException` keeps the body on.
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
    found.push(String(key), ...everyString((value as Record<PropertyKey, unknown>)[key], seen));
  }

  return found;
}

async function failure(name: string): Promise<unknown> {
  return source.getAll(name, { fallback: 'credential' }).then(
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

describe('an API server failure', () => {
  it('reads a Secret from the same server, so the failures below are the client', async () => {
    const record = await source.getAll('ok', { fallback: 'credential' });

    expect(record.fields.get('password')?.klass).toBe('credential');
  });

  it('does not carry a Secret sent with a 500 into the error', async () => {
    const error = await failure('secret-500');

    expect(error).toBeInstanceOf(K8sApiError);
    expect(error).toMatchObject({ code: 500, statusCode: 500, path: 'payments/secret-500' });
    expect((error as Error).cause).toBeUndefined();
    expectNoCanary(error);
  });

  it('does not carry a text body sent with a 502 into the error', async () => {
    const error = await failure('secret-502');

    expect(error).toMatchObject({ name: 'K8sApiError', code: 502 });
    expectNoCanary(error);
  });

  it('keeps a Status reason and drops the Status message', async () => {
    const error = await failure('forbidden');

    expect(error).toMatchObject({ code: 403, reason: 'Forbidden' });
    expect((error as Error).message).toMatch(/403 \(Forbidden\)/);
    expectNoCanary(error);
  });

  it('does not carry the text V8 quotes from a malformed 200 into the error', async () => {
    const error = await failure('malformed');

    expect(error).toBeInstanceOf(K8sApiError);
    expect(error).toMatchObject({ code: undefined });
    expect((error as Error).message).toMatch(/SyntaxError/);
    expectNoCanary(error);
  });

  it('still reports a 404 as an absence', async () => {
    expect(await source.getOptional('missing')).toBeNull();
  });
});
