/**
 * What a `node:diagnostics_channel` subscriber records while an HTTP client
 * sends a value, for the clients and integrations core's tests cannot load
 * in-process: the undici package, `sensitive-undici`, `sensitive-fetch` and
 * `sensitive-axios` resolve core by name, which is core's `dist`, and a vitest
 * file in core holds core's source: two copies of the class.
 *
 * So this runs under plain Node. Core is imported by name (`dist`, as
 * `worker-consume.mjs` does), lite through core's own resolution, and each
 * integration from its package directory, whose `node_modules` link back to
 * the same `dist`, so the process holds one copy of the class.
 *
 * `argv[2]` names the client. Every shape of the leak matrix and a raw string
 * go through it in turn, and one `REPORT ` line on stdout carries, per shape,
 * what each client-side channel recorded and the error the call ended in. The
 * server answers `ok` and echoes nothing, and no server-side channel is
 * subscribed: the server is the destination, a different process in a real
 * deployment. The canary arrives through the environment, never the source.
 */
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';

import * as core from '@platform-sec/sensitive-string-core';

const CANARY = process.env.INTROSPECT_CANARY;
if (typeof CANARY !== 'string' || CANARY.length === 0) {
  throw new Error('INTROSPECT_CANARY is not set');
}

const PACKAGES = join(dirname(fileURLToPath(import.meta.url)), '../../../..');
const fromPackage = (name, specifier) =>
  createRequire(join(PACKAGES, name, 'package.json'))(specifier);
const lite = createRequire(join(PACKAGES, 'sensitive-core', 'package.json'))(
  '@platform-sec/sensitive-string-lite'
);

const { SensitiveString } = core;
const CTX = { name: 'introspection', reason: 'building a shape' };
const ApiKey = lite.createSensitive({
  policies: {
    credential: { name: 'credential', redact: () => '[api-key]', requireConstantTimeEquals: true },
  },
});

/** The leak matrix's shapes, and the raw string every client is controlled with. */
const SHAPES = {
  'raw string': () => CANARY,
  SensitiveString: () => new SensitiveString(CANARY, 'credential', 'api_key'),
  sealed: () => new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true }),
  'sealed from bytes': () =>
    SensitiveString.fromBuffer(Buffer.from(CANARY), 'credential', 'api_key'),
  derived: () =>
    new SensitiveString(`${CANARY}-suffix`, 'credential', 'api_key').substring(
      0,
      CANARY.length,
      CTX
    ),
  'rebuilt from the wire': () =>
    SensitiveString.deserialize(
      new SensitiveString(CANARY, 'credential', 'api_key').serialize(CTX)
    ),
  cleared: () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key');
    value.clear(CTX);
    return value;
  },
  'createSensitive() class': () => new ApiKey(CANARY, 'credential', 'api_key'),
};

const text = (part) => {
  if (part === undefined || part === null) return '';
  if (Buffer.isBuffer(part) || part instanceof Uint8Array)
    return Buffer.from(part).toString('latin1');
  if (Array.isArray(part)) return part.map(text).join('\n');
  return typeof part === 'string' ? part : inspect(part, { depth: 4 });
};

/**
 * What an instrumentation reads off each client-side channel: the headers and
 * body it was given, and the whole message inspected, which is what a
 * subscriber that keeps the message and logs it would print.
 */
const CHANNELS = {
  'http.client.request.start': ({ request }) => [
    `${request.method} ${request.path}`,
    inspect(request.getHeaders(), { depth: 4 }),
    request._header ?? '',
    inspect(request, { depth: 2 }),
  ],
  'http.client.request.error': ({ request, error }) => [
    request._header ?? '',
    inspect(error, { depth: 2 }),
  ],
  'http.client.response.finish': ({ request }) => [request._header ?? ''],
  'net.client.socket': ({ socket }) => [inspect(socket, { depth: 1 })],
  'undici:request:create': ({ request }) => [
    `${request.method} ${request.origin}${request.path}`,
    text(request.headers),
    text(request.body),
    inspect(request, { depth: 2 }),
  ],
  'undici:client:sendHeaders': ({ headers }) => [text(headers)],
  'undici:request:bodyChunkSent': ({ chunk }) => [text(chunk)],
  'undici:request:bodySent': ({ request }) => [text(request.body)],
  'undici:request:headers': ({ response }) => [text(response?.headers)],
  'undici:request:error': ({ error }) => [inspect(error, { depth: 2 })],
  'undici:client:beforeConnect': ({ connectParams }) => [inspect(connectParams)],
  'undici:client:connectError': ({ error }) => [inspect(error, { depth: 2 })],
};

const server = createServer((request, response) => {
  request.resume();
  request.on('end', () => {
    response.setHeader('content-type', 'application/json');
    response.end('{"ok":true}');
  });
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const ORIGIN = `http://127.0.0.1:${String(server.address().port)}`;

/**
 * Each client sends the value as a header, in the query and in a JSON body: the
 * places an instrumentation is most often configured to record.
 */
const CLIENTS = {
  // No integration: the value is handed to the client as is.
  'undici.request': async (value) => {
    const { request } = fromPackage('sensitive-undici', 'undici');
    const response = await request(`${ORIGIN}/charges?trace=${encodeURIComponent(value)}`, {
      method: 'POST',
      headers: { authorization: value, 'content-type': 'application/json' },
      body: JSON.stringify({ token: value }),
    });
    await response.body.text();
  },
  'sensitive-undici sensitiveRequest': async (value) => {
    const { sensitiveRequest, bearer } = fromPackage(
      'sensitive-undici',
      '@platform-sec/sensitive-string-undici'
    );
    const response = await sensitiveRequest(`${ORIGIN}/charges`, {
      method: 'POST',
      headers: { authorization: typeof value === 'string' ? `Bearer ${value}` : bearer(value) },
      query: { trace: value },
      json: { token: value },
      allowInsecureTransport: true,
      reason: 'introspection',
    });
    await response.json();
  },
  'sensitive-fetch sensitiveFetch': async (value) => {
    const { sensitiveFetch, bearer } = fromPackage(
      'sensitive-fetch',
      '@platform-sec/sensitive-string-fetch'
    );
    // Awaited itself rather than through `.json()`: that helper awaits an inner
    // promise, so a refused request leaves the returned one rejected with no
    // handler, and the process dies of an unhandled rejection.
    const response = await sensitiveFetch(`${ORIGIN}/charges`, {
      method: 'POST',
      headers: { authorization: typeof value === 'string' ? `Bearer ${value}` : bearer(value) },
      searchParams: { trace: value },
      sensitiveJson: { token: value },
      allowInsecureTransport: true,
      reason: 'introspection',
    });
    await response.text();
  },
  'sensitive-axios over node:http': async (value) => {
    const axios = fromPackage('sensitive-axios', 'axios');
    const { createSensitiveAxios, bearer } = fromPackage(
      'sensitive-axios',
      '@platform-sec/sensitive-string-axios'
    );
    const api = createSensitiveAxios(axios.create({ baseURL: ORIGIN, proxy: false }), {
      allowInsecureTransport: true,
      reason: 'introspection',
    });
    await api.post(
      '/charges',
      { token: value },
      {
        headers: { Authorization: typeof value === 'string' ? `Bearer ${value}` : bearer(value) },
        params: { trace: value },
      }
    );
  },
};

const client = CLIENTS[process.argv[2]];
if (client === undefined) {
  throw new Error(`no client ${String(process.argv[2])}`);
}

const report = {};
for (const [shape, make] of Object.entries(SHAPES)) {
  const records = [];
  const handlers = Object.entries(CHANNELS).map(([channel, read]) => {
    const handler = (message) => {
      try {
        records.push({ channel, parts: read(message).map(text) });
      } catch (error) {
        records.push({ channel, parts: [`recorder threw ${String(error?.message)}`] });
      }
    };
    subscribe(channel, handler);
    return [channel, handler];
  });
  let error = null;
  try {
    await client(make());
  } catch (caught) {
    error = { name: caught?.name, code: caught?.code, message: String(caught?.message) };
  }
  for (const [channel, handler] of handlers) {
    unsubscribe(channel, handler);
  }
  report[shape] = { records, error };
}

server.closeAllConnections();
server.close();
process.stdout.write(`REPORT ${JSON.stringify(report)}\n`);
