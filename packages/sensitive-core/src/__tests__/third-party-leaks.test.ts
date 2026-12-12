/**
 * The leak matrix: a value put through the code it actually meets in a service,
 * real loggers, error trackers, tracers, serializers and the runtime's own
 * renderers, with no integration of ours in between. Every cell asserts that the
 * plaintext, and its base64 and hex forms, never reach the output, and that the
 * third party does not throw on the value.
 *
 * Three shapes of value: a `SensitiveString`, a sealed one, and a value of a
 * class from `createSensitive()` with a redaction of its own, since the walkers
 * and renderers reach each through a different path.
 *
 * What the matrix does not claim: that the output is useful. A logger that
 * renders `{ klass, label }` for a value has not leaked it, and that is all a
 * cell asserts. What each third party renders is printed by `LEAK_MATRIX_PRINT=1`.
 */

import assert from 'node:assert';
import { execFile } from 'node:child_process';
import { Console } from 'node:console';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { Writable } from 'node:stream';
import * as util from 'node:util';
import * as v8 from 'node:v8';
import { MessageChannel } from 'node:worker_threads';

import { createStackParser, createTransport, Scope, ServerRuntimeClient } from '@sentry/core';
import {
  BasicTracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
} from '@opentelemetry/sdk-trace-base';
import createDebug from 'debug';
import express from 'express';
import fastJsonStringify from 'fast-json-stringify';
import fastSafeStringify from 'fast-safe-stringify';
import Fastify from 'fastify';
import { stringify as flattedStringify } from 'flatted';
import * as jsYaml from 'js-yaml';
import _ from 'lodash';
import log4js from 'log4js';
import pino from 'pino';
import safeStableStringify from 'safe-stable-stringify';
import { afterAll, describe, expect, it, vi } from 'vitest';
import winston from 'winston';
import * as yaml from 'yaml';

import { createSensitive } from '@platform-sec/sensitive-string-lite';
import { SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_leak_matrix_K7v2';
const FORMS = [
  CANARY,
  Buffer.from(CANARY).toString('base64'),
  Buffer.from(CANARY).toString('hex'),
  Buffer.from(CANARY).toString('base64url'),
];
const PRINT = process.env['LEAK_MATRIX_PRINT'] === '1';

const ApiKey = createSensitive({
  policies: {
    credential: {
      name: 'credential',
      redact: () => '[api-key]',
      requireConstantTimeEquals: true,
    },
  },
});

/** One shape of value, made fresh per cell so no cell sees another's state. */
const SHAPES: [string, () => unknown][] = [
  ['SensitiveString', () => new SensitiveString(CANARY, 'credential', 'api_key')],
  ['sealed', () => new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true })],
  ['createSensitive() class', () => new ApiKey(CANARY, 'credential', 'api_key')],
];

function expectClean(output: string | Uint8Array, where: string): void {
  if (typeof output === 'string') {
    for (const form of FORMS) {
      expect(output, where).not.toContain(form);
    }
    return;
  }

  const bytes = Buffer.from(output);
  for (const encoding of ['utf8', 'utf16le', 'latin1'] as const) {
    expect(bytes.indexOf(Buffer.from(CANARY, encoding)), `${where} (${encoding})`).toBe(-1);
  }
  expectClean(bytes.toString('latin1'), where);
}

function collector(): { lines: string[]; stream: Writable } {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk: Buffer | string, _encoding, done) {
      lines.push(String(chunk));
      done();
    },
  });
  return { lines, stream };
}

class Exploding extends Error {
  constructor(value: unknown) {
    super(`request failed for ${String(value)}`, { cause: value });
    this.name = 'Exploding';
  }
}

/**
 * Each sink takes a value and returns what the third party wrote. A sink that
 * returns bytes is searched as bytes in three encodings.
 */
type Sink = (value: unknown) => string | Uint8Array | Promise<string | Uint8Array>;

const RUNTIME: Record<string, Sink> = {
  'String(), template, concatenation': (v) => `${String(v)} ${v as string} ${(v as string) + ''}`,
  'util.inspect, default': (v) => util.inspect({ token: v }),
  'util.inspect, depth Infinity, showHidden, getters': (v) =>
    util.inspect(
      { token: v, list: [v], map: new Map([['k', v]]) },
      {
        depth: Infinity,
        showHidden: true,
        getters: true,
      }
    ),
  'util.inspect, customInspect false': (v) =>
    util.inspect({ token: v }, { customInspect: false, showHidden: true, depth: Infinity }),
  'util.format, every specifier': (v) =>
    util.format('%s %o %O %j %d %i %f', v, v, { token: v }, { token: v }, v, v, v),
  'util.formatWithOptions, colors': (v) => util.formatWithOptions({ colors: true }, '%o', { v }),
  'console.log, console.dir, console.table, console.error': (v) => {
    const { lines, stream } = collector();
    const console = new Console({ stdout: stream, stderr: stream });
    console.log({ token: v }, v);
    console.dir({ token: v }, { showHidden: true, depth: null });
    console.table([{ token: v }]);
    console.error(new Exploding(v));
    console.trace('trace %o', v);
    return lines.join('');
  },
  'JSON.stringify, replacer and indent': (v) =>
    JSON.stringify({ token: v, list: [v] }, (_key, value: unknown) => value, 2),
  'structuredClone, then every renderer': (v) => {
    const clone: unknown = structuredClone({ token: v });
    return `${JSON.stringify(clone)} ${util.inspect(clone, { showHidden: true })}`;
  },
  'v8.serialize': (v) => v8.serialize({ token: v }),
  'MessageChannel postMessage': (v) =>
    new Promise((done) => {
      const { port1, port2 } = new MessageChannel();
      port2.once('message', (message: unknown) => {
        port1.close();
        port2.close();
        done(`${JSON.stringify(message)} ${util.inspect(message, { showHidden: true })}`);
      });
      port1.postMessage({ token: v });
    }),
  'Error cause and AggregateError, inspected': (v) =>
    util.inspect(new AggregateError([new Exploding(v)], 'many', { cause: v }), { depth: 10 }),
  'assert.deepStrictEqual failure message': (v) => {
    try {
      assert.deepStrictEqual({ token: v }, { token: 'other' });
      return '';
    } catch (error) {
      return `${(error as Error).message} ${util.inspect(error)}`;
    }
  },
  URLSearchParams: (v) => new URLSearchParams({ token: v as string }).toString(),
  'spread, Object.entries, Object.assign': (v) =>
    JSON.stringify([{ ...(v as object) }, Object.entries(v as object), Object.assign({}, v)]),
};

const THIRD_PARTY: Record<string, Sink> = {
  'pino, object, message and error': (v) => {
    const { lines, stream } = collector();
    const logger = pino({ level: 'trace' }, stream);
    logger.info({ token: v, nested: { list: [v] } }, 'login');
    logger.info(v as object);
    logger.info('message %s %o', v, v as object);
    logger.error(new Exploding(v));
    logger.error({ err: new Exploding(v) }, 'failed');
    logger.child({ token: v }).warn('child');
    return lines.join('');
  },
  'winston json, simple and prettyPrint, no format of ours': (v) => {
    const out: string[] = [];
    for (const format of [
      winston.format.json(),
      winston.format.simple(),
      winston.format.prettyPrint({ depth: 10 }),
      winston.format.combine(winston.format.errors({ stack: true }), winston.format.json()),
    ]) {
      const { lines, stream } = collector();
      const logger = winston.createLogger({
        format,
        transports: [new winston.transports.Stream({ stream })],
      });
      logger.info('login', { token: v });
      logger.info(v as object);
      logger.error(new Exploding(v));
      out.push(...lines);
    }
    return out.join('');
  },
  'log4js basic and pattern layouts': async (v) => {
    const lines: string[] = [];
    const write = vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      lines.push(String(chunk));
      return true;
    });
    try {
      log4js.configure({
        appenders: {
          basic: { type: 'stdout', layout: { type: 'basic' } },
          pattern: {
            type: 'stdout',
            layout: { type: 'pattern', pattern: '%m %x{t}', tokens: { t: () => String(v) } },
          },
        },
        categories: { default: { appenders: ['basic', 'pattern'], level: 'trace' } },
      });
      const logger = log4js.getLogger('matrix');
      logger.info('login', { token: v }, v);
      logger.error(new Exploding(v));
      await new Promise<void>((done) => log4js.shutdown(() => done()));
    } finally {
      write.mockRestore();
    }
    return lines.join('');
  },
  'debug, %o %O %s %j': (v) => {
    const lines: string[] = [];
    const log = createDebug('leak-matrix');
    log.enabled = true;
    log.log = (...args: unknown[]) => lines.push(util.format(...args));
    log('%o %O %s %j', { token: v }, { token: v }, v, { token: v });
    return lines.join('');
  },
  // The client `@sentry/node` extends, without its OpenTelemetry stack: the
  // event pipeline and its normalization are this client's.
  'Sentry: exception, message, event, extra, context, user, tags, breadcrumb': async (v) => {
    const sent: (string | Uint8Array)[] = [];
    const client = new ServerRuntimeClient({
      dsn: 'https://public@o0.ingest.sentry.io/0',
      integrations: [],
      stackParser: createStackParser(),
      sendDefaultPii: true,
      normalizeDepth: 10,
      transport: (options) =>
        createTransport(options, (request) => {
          sent.push(request.body);
          return Promise.resolve({ statusCode: 200 });
        }),
    });
    client.init();
    const scope = new Scope();
    scope.setClient(client);
    scope.addBreadcrumb({ message: `login ${String(v)}`, data: { token: v } });
    scope.setUser({ id: 'u1', token: v });
    scope.setContext('auth', { token: v });
    scope.setExtras({ token: v, list: [v] });
    scope.setTag('label', String(v));
    client.captureException(new Exploding(v), {}, scope);
    client.captureMessage(`login ${String(v)}`, 'info', {}, scope);
    client.captureEvent(
      { message: 'event', extra: { token: v }, contexts: { auth: { token: v } } },
      {},
      scope
    );
    await client.flush(2_000);
    await client.close(2_000);
    expect(sent.length).toBeGreaterThan(0);
    return Buffer.concat(sent.map((body) => Buffer.from(body)));
  },
  'OpenTelemetry span: attributes, events, status, recorded exception': async (v) => {
    const exporter = new InMemorySpanExporter();
    const provider = new BasicTracerProvider({
      spanProcessors: [new SimpleSpanProcessor(exporter)],
    });
    const span = provider.getTracer('leak-matrix').startSpan(`login ${String(v)}`);
    span.setAttribute('token', v as string);
    span.setAttributes({ label: String(v), list: [v as string] });
    span.addEvent('auth', { token: v as string });
    span.recordException(new Exploding(v));
    span.setStatus({ code: 2, message: String(v) });
    span.end();
    await provider.forceFlush();
    const out = exporter.getFinishedSpans().map((finished) =>
      safeStableStringify({
        name: finished.name,
        attributes: finished.attributes,
        events: finished.events,
        status: finished.status,
      })
    );
    await provider.shutdown();
    return out.join('');
  },
  'fastify reply, with and without a response schema': async (v) => {
    const app = Fastify();
    app.get('/plain', () => ({ token: v, list: [v] }));
    app.get('/raw', (_request, reply) => reply.send(v));
    app.get(
      '/schema',
      {
        schema: {
          response: {
            200: {
              type: 'object',
              properties: {
                token: { type: 'string' },
                object: { type: 'object', additionalProperties: true },
                any: {},
              },
            },
          },
        },
      },
      () => ({ token: v, object: v, any: v })
    );
    app.get('/error', () => {
      throw new Exploding(v);
    });
    const bodies: string[] = [];
    for (const url of ['/plain', '/raw', '/schema', '/error']) {
      bodies.push((await app.inject({ method: 'GET', url })).body);
    }
    await app.close();
    return bodies.join('\n');
  },
  'fast-json-stringify, string, object and untyped': (v) =>
    fastJsonStringify({
      type: 'object',
      properties: { token: { type: 'string' }, object: { type: 'object' }, any: {} },
    })({ token: v, object: v, any: v }),
  'express res.json, res.send and the default error page': async (v) => {
    const app = express();
    app.get('/json', (_request, response) => {
      response.json({ token: v });
    });
    app.get('/send', (_request, response) => {
      response.send(v);
    });
    app.get('/error', () => {
      throw new Exploding(v);
    });
    const server = app.listen(0, '127.0.0.1');
    await new Promise((done) => server.once('listening', done));
    const { port } = server.address() as { port: number };
    const bodies: string[] = [];
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      for (const path of ['/json', '/send', '/error']) {
        bodies.push(await (await fetch(`http://127.0.0.1:${String(port)}${path}`)).text());
      }
      bodies.push(errors.mock.calls.map((call) => util.format(...(call as unknown[]))).join(''));
    } finally {
      errors.mockRestore();
      await new Promise((done) => server.close(done));
    }
    return bodies.join('\n');
  },
  'safe-stable-stringify, fast-safe-stringify, flatted': (v) => {
    const circular: Record<string, unknown> = { token: v };
    circular['self'] = circular;
    return [
      safeStableStringify(circular),
      fastSafeStringify(circular),
      flattedStringify(circular),
    ].join('\n');
  },
  'yaml and js-yaml': (v) =>
    `${yaml.stringify({ token: v })}\n${jsYaml.dump({ token: v }, { skipInvalid: true })}`,
  'lodash: cloneDeep, toString, template, merge': (v) => {
    const clone = _.cloneDeep({ token: v });
    let cloneRendering: string;
    try {
      cloneRendering = `${String(clone.token)} ${JSON.stringify(clone)} ${util.inspect(clone)}`;
    } catch (error) {
      cloneRendering = `threw ${(error as Error).name}`;
    }
    return [
      cloneRendering,
      _.toString(v),
      _.template('<%= t %>')({ t: v }),
      JSON.stringify(_.merge({}, { token: v })),
    ].join('\n');
  },
};

afterAll(() => {
  log4js.shutdown();
});

describe.each(SHAPES)('the leak matrix, for a %s', (shape, make) => {
  for (const [group, sinks] of [
    ['the runtime', RUNTIME],
    ['third parties', THIRD_PARTY],
  ] as const) {
    describe(group, () => {
      for (const [name, sink] of Object.entries(sinks)) {
        it(name, async () => {
          const output = await sink(make());

          if (PRINT) {
            const text =
              typeof output === 'string' ? output : Buffer.from(output).toString('latin1');
            process.stderr.write(`\n[${shape}] ${name}\n${text.slice(0, 1_500)}\n`);
          }

          expectClean(output, `${shape}: ${name}`);
        });
      }
    });
  }
});

// What Node itself prints for a value nobody caught, in a process that dies of
// it. Built packages only, since the child loads them by path.
const coreDist = resolve(process.cwd(), 'packages/sensitive-core/dist/index.js');
const liteDist = resolve(process.cwd(), 'packages/sensitive-lite/dist/index.js');

describe.skipIf(!existsSync(coreDist) || !existsSync(liteDist))(
  'what Node prints for a value nobody caught',
  () => {
    const make = [
      `const { SensitiveString } = require(${JSON.stringify(coreDist)});`,
      `const { createSensitive } = require(${JSON.stringify(liteDist)});`,
      `const values = { plain: new SensitiveString(${JSON.stringify(CANARY)}, 'credential', 'k'),`,
      `  sealed: new SensitiveString(${JSON.stringify(CANARY)}, 'credential', 'k', { sealed: true }),`,
      `  lite: new (createSensitive())(${JSON.stringify(CANARY)}, 'credential', 'k') };`,
      'const value = values[process.argv[1]];',
    ].join('\n');

    const run = (body: string, which: string): Promise<string> =>
      new Promise((done) => {
        execFile(process.execPath, ['-e', `${make}\n${body}`, which], (_error, stdout, stderr) => {
          done(`${stdout}${stderr}`);
        });
      });

    for (const which of ['plain', 'sealed', 'lite']) {
      it(`a thrown value, an unhandled rejection and a thrown Error carrying it, ${which}`, async () => {
        const outputs = await Promise.all([
          run('throw value;', which),
          run('Promise.reject(value);', which),
          run('throw new Error(`failed for ${value}`, { cause: value });', which),
          run('Promise.reject(Object.assign(new Error("failed"), { token: value }));', which),
        ]);

        if (PRINT) {
          process.stderr.write(
            `\n[${which}] uncaught\n${outputs.join('\n---\n').slice(0, 2_000)}\n`
          );
        }

        for (const output of outputs) {
          // The process died of the value, not of a failure to load the packages.
          expect(output).toMatch(/Node\.js v\d+/);
          expect(output).not.toMatch(/Cannot find module|SyntaxError/);
          expectClean(output, `uncaught, ${which}`);
        }
      });
    }
  }
);
