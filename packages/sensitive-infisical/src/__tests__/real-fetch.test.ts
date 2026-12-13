import { spawnSync } from 'node:child_process';
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SensitiveString } from '@platform-sec/sensitive-string-core';

import { fetchTransport } from '../transport.js';
import { InfisicalSecretSource } from '../source.js';

/**
 * The default transport over the runtime's own `fetch`, against a local server.
 *
 * The sweep in `infisical-security.test.ts` runs against a fake transport, so it
 * never sees what undici does with a body that stops halfway or a socket that
 * never answers. This file does, and it also pins two things the runtime does
 * that this package cannot change: what `NODE_DEBUG` prints, and what a
 * `diagnostics_channel` subscriber (an APM agent) is handed.
 */

const CANARY = 'LEAKED_SECRET_c5_infisical';
const TOKEN = 'LEAKED_TOKEN_c5_infisical_tok';

function body(): string {
  return JSON.stringify({
    secrets: [{ secretKey: 'DB_PASSWORD', secretValue: CANARY, type: 'shared', version: 1 }],
    imports: [],
  });
}

function reply(response: ServerResponse, status: number, text: string): void {
  response.writeHead(status, { 'content-type': 'application/json' });
  response.end(text);
}

function route(request: IncomingMessage, response: ServerResponse): void {
  const folder = new URL(request.url ?? '/', 'http://local').searchParams
    .get('secretPath')
    ?.replace(/^\//, '');
  const whole = body();

  switch (folder) {
    case 'db':
      return reply(response, 200, whole);
    case 'truncated':
      return reply(response, 200, whole.slice(0, -5));
    case 'not-json':
      return reply(response, 200, CANARY);
    case 'reset':
      // Headers promise more than is sent, then the socket goes away mid-body.
      response.writeHead(200, { 'content-length': String(whole.length + 100) });
      response.write(whole.slice(0, -10));
      setTimeout(() => response.socket?.destroy(), 10);
      return;
    case 'hang':
      return;
    default:
      return reply(response, 404, '{"message":"not found"}');
  }
}

let server: Server;
let endpoint: string;
const sockets = new Set<Socket>();

beforeAll(async () => {
  server = createServer(route);
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  endpoint = `http://127.0.0.1:${typeof address === 'object' && address !== null ? address.port : 0}`;
});

afterAll(async () => {
  for (const socket of sockets) {
    socket.destroy();
  }
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

/** Every string reachable from a value through own properties, enumerable or not. */
function ownStrings(value: unknown, seen = new WeakSet<object>(), depth = 0): string[] {
  if (typeof value === 'string') {
    return [value];
  }
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null || depth > 12) {
    return [];
  }
  if (seen.has(value)) {
    return [];
  }
  seen.add(value);

  return Reflect.ownKeys(value).flatMap((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);

    return descriptor !== undefined && 'value' in descriptor
      ? ownStrings(descriptor.value, seen, depth + 1)
      : [];
  });
}

function source(timeoutMs?: number): InfisicalSecretSource {
  const token = new SensitiveString(TOKEN, 'credential', 'infisical-token');

  return new InfisicalSecretSource({
    token,
    projectId: 'p1',
    environment: 'prod',
    cache: { ttl: 0 },
    ...(timeoutMs === undefined
      ? { endpoint }
      : { transport: fetchTransport({ endpoint, timeoutMs }) }),
  });
}

describe('the default transport over a real socket', () => {
  it('reads a secret and wraps it', async () => {
    const record = await source().getAll('db', { fallback: 'credential' });

    expect(record.fields.get('DB_PASSWORD')?.reveal({ name: 'test' })).toBe(CANARY);
    expect(JSON.stringify(record)).not.toContain(CANARY);
  });

  it.each([
    ['a body that stops halfway', 'reset', undefined],
    ['a body that is truncated JSON', 'truncated', undefined],
    ['a body that is the bare secret', 'not-json', undefined],
    ['a server that never answers', 'hang', 50],
  ] as const)('puts no secret and no token in the error for %s', async (_name, path, timeout) => {
    const failure: unknown = await source(timeout)
      .getAll(path, { fallback: 'credential' })
      .then(
        () => undefined,
        (error: unknown) => error
      );

    expect(failure).toBeInstanceOf(Error);

    for (const text of [...ownStrings(failure), String(failure)]) {
      for (const secret of [CANARY, TOKEN]) {
        expect(text).not.toContain(secret);
        expect(text).not.toContain(Buffer.from(secret).toString('base64'));
        expect(text).not.toContain(Buffer.from(secret).toString('hex'));
      }
    }
  });
});

describe('what the runtime exposes, which this package cannot change', () => {
  it('hands a diagnostics_channel subscriber the token in the request headers', async () => {
    // Pinned so a change in undici is noticed: an APM agent that records
    // outgoing request headers records the Infisical token. See the README.
    const sent: string[] = [];
    const listener = (message: unknown): void => {
      const headers = (message as { headers?: unknown }).headers;
      sent.push(typeof headers === 'string' ? headers : '');
    };

    subscribe('undici:client:sendHeaders', listener);
    try {
      await source().getAll('db', { fallback: 'credential' });
    } finally {
      unsubscribe('undici:client:sendHeaders', listener);
    }

    expect(sent.some((headers) => headers.includes(`authorization: Bearer ${TOKEN}`))).toBe(true);
    expect(sent.join('\n')).not.toContain(CANARY);
  });

  it('prints neither the token nor the body under NODE_DEBUG', () => {
    // A child, because `NODE_DEBUG` is read once at startup. It makes the
    // request this transport makes, with the runtime's own fetch, so what it
    // pins is the runtime's logging rather than this package's.
    const script = `
      import { createServer } from 'node:http';
      const server = createServer((request, response) => {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(
          JSON.stringify({ secrets: [{ secretKey: 'DB_PASSWORD', secretValue: process.env.CANARY }] })
        );
      });
      server.listen(0, '127.0.0.1', async () => {
        const { port } = server.address();
        const response = await fetch(
          'http://127.0.0.1:' + port + '/api/v3/secrets/raw?workspaceId=p1&environment=prod&secretPath=%2Fdb',
          { headers: { authorization: 'Bearer ' + process.env.TOKEN, accept: 'application/json' } }
        );
        await response.text();
        server.close();
        console.log('DONE');
      });
    `;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      env: {
        ...process.env,
        NODE_DEBUG: 'http,https,net,tls,fetch,undici',
        CANARY,
        TOKEN,
      },
      encoding: 'utf8',
      timeout: 10_000,
    });
    const output = `${child.stdout}\n${child.stderr}`;

    expect(child.stdout).toContain('DONE');
    // The debug output was on, or the assertions below would pass on nothing.
    expect(child.stderr).toMatch(/FETCH \d+: received response to GET/);
    expect(output).not.toContain(CANARY);
    expect(output).not.toContain(TOKEN);
  });
});
