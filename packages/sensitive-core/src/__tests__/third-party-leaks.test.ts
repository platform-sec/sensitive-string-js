/**
 * The leak matrix: a value put through the code it actually meets in a service,
 * real loggers, error trackers, tracers, serializers and the runtime's own
 * renderers, with no integration of ours in between. Every cell asserts that the
 * plaintext, and its base64 and hex forms, never reach the output, and that the
 * output does mention the value (its redaction or its label), so a cell whose
 * capture comes back empty fails rather than passing for having seen nothing.
 *
 * Shapes of value: a `SensitiveString`, a sealed one, one sealed from bytes, one
 * derived by an operation, one rebuilt from the wire, one cleared, and a value of
 * a class from `createSensitive()` with a redaction of its own. Each holds or
 * renders its value differently.
 *
 * What the matrix does not claim: that the output is useful. A logger that
 * renders `{ klass, label }` for a value has not leaked it, and that is all a
 * cell asserts. What each third party renders is printed by `LEAK_MATRIX_PRINT=1`.
 * A debugger is the one reader shown to reach an unsealed value's plaintext; the
 * last describe pins that, and that a sealed value keeps it out.
 */

import assert from 'node:assert';
import { execFile } from 'node:child_process';
import { Console } from 'node:console';
import { existsSync } from 'node:fs';
import { Session } from 'node:inspector';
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
import { ClearedSensitiveValueError, SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_leak_matrix_K7v2';
/**
 * The plaintext and its encodings. Base64 depends on where the value starts
 * within its 3-byte group, so each alignment is searched with the encoding of
 * the canary's whole groups at that alignment alone: the bytes before its first
 * group boundary and after its last are dropped, so no character of a needle
 * depends on what surrounds the value.
 */
const FORMS = [
  CANARY,
  Buffer.from(CANARY).toString('hex'),
  Buffer.from(CANARY).toString('hex').toUpperCase(),
  ...[0, 1, 2].flatMap((offset) => {
    const interior = Buffer.from(CANARY).subarray((3 - offset) % 3);
    const groups = interior.subarray(0, interior.length - (interior.length % 3));
    return [groups.toString('base64'), groups.toString('base64url')];
  }),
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

const CTX = { name: 'leak-matrix', reason: 'building a shape' };
const FACADE_MARKER = '[REDACTED:credential]';

/**
 * One shape of value, made fresh per cell so no cell sees another's state, and
 * the redaction it renders.
 */
const SHAPES: [string, () => unknown, string][] = [
  ['SensitiveString', () => new SensitiveString(CANARY, 'credential', 'api_key'), FACADE_MARKER],
  [
    'sealed',
    () => new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true }),
    FACADE_MARKER,
  ],
  [
    'sealed from bytes',
    () => SensitiveString.fromBuffer(Buffer.from(CANARY), 'credential', 'api_key'),
    FACADE_MARKER,
  ],
  [
    'derived',
    () =>
      new SensitiveString(`${CANARY}-suffix`, 'credential', 'api_key').substring(
        0,
        CANARY.length,
        CTX
      ),
    FACADE_MARKER,
  ],
  [
    'rebuilt from the wire',
    () =>
      SensitiveString.deserialize(
        new SensitiveString(CANARY, 'credential', 'api_key').serialize(CTX)
      ),
    FACADE_MARKER,
  ],
  [
    'cleared',
    () => {
      const value = new SensitiveString(CANARY, 'credential', 'api_key');
      value.clear(CTX);
      return value;
    },
    FACADE_MARKER,
  ],
  ['createSensitive() class', () => new ApiKey(CANARY, 'credential', 'api_key'), '[api-key]'],
];

/**
 * The output mentions the value: its redaction, or its label where the third
 * party renders own properties, in plain or URL encoding.
 */
function expectRendered(output: string | Uint8Array, marker: string, where: string): void {
  const text = typeof output === 'string' ? output : Buffer.from(output).toString('latin1');
  const mentions = [marker, encodeURIComponent(marker), 'api_key'];
  expect(
    mentions.some((mention) => text.includes(mention)),
    `${where}: the output never mentions the value`
  ).toBe(true);
}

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
 * returns bytes is searched as bytes in three encodings. A sink that returns a
 * list has each part checked on its own, so one part that renders cannot cover
 * for another that rendered nothing.
 */
type Output = string | Uint8Array;
type Sink = (value: unknown) => Output | Output[] | Promise<Output | Output[]>;

const RUNTIME: Record<string, Sink> = {
  'String(), template, concatenation': (v) => [String(v), `${v as string}`, (v as string) + ''],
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
    util.inspect(
      { token: v },
      { customInspect: false, showHidden: true, getters: true, depth: Infinity }
    ),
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
    return [JSON.stringify(clone), util.inspect(clone, { showHidden: true })];
  },
  'v8.serialize': (v) => v8.serialize({ token: v }),
  'MessageChannel postMessage': (v) =>
    new Promise((done) => {
      const { port1, port2 } = new MessageChannel();
      port2.once('message', (message: unknown) => {
        port1.close();
        port2.close();
        done([JSON.stringify(message), util.inspect(message, { showHidden: true })]);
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
      return [(error as Error).message, util.inspect(error)];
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
    return lines;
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
      // One part per format: the json format writes an Error as its name alone,
      // so a single record cannot be held to mentioning the value.
      out.push(lines.join(''));
    }
    return out;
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
          pattern: { type: 'stdout', layout: { type: 'pattern', pattern: '%c %m' } },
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
    return lines;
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
    scope.setExtras({ token: v });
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
    // One envelope per capture: an exception, a message and an event.
    expect(sent).toHaveLength(3);
    return Buffer.concat(sent.map((body) => Buffer.from(body)));
  },
  // A span keeps primitive attributes only, so a value given as an attribute is
  // dropped rather than rendered, which this pins; what reaches the span is a
  // string the caller made of it, as a name, a status or an exception message.
  'OpenTelemetry span: drops a value attribute, renders the strings made of it': async (v) => {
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
    const [finished] = exporter.getFinishedSpans();
    expect(finished?.attributes['token']).toBeUndefined();
    expect(finished?.attributes['list']).toBeUndefined();
    expect(finished?.events.find((event) => event.name === 'auth')?.attributes).toEqual({});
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
    for (const [url, status] of [
      ['/plain', 200],
      ['/raw', 200],
      ['/schema', 200],
      ['/error', 500],
    ] as const) {
      const response = await app.inject({ method: 'GET', url });
      expect(response.statusCode, url).toBe(status);
      bodies.push(response.body);
    }
    await app.close();
    return bodies;
  },
  'fast-json-stringify, string, object and untyped': (v) =>
    fastJsonStringify({
      type: 'object',
      properties: { token: { type: 'string' }, object: { type: 'object' }, any: {} },
    })({ token: v, object: v, any: v }),
  'express res.json, res.send and the default error page': async (v) => {
    const app = express();
    // Not 'test', which vitest sets and which keeps express from logging the
    // error, so the console capture below has something to capture.
    app.set('env', 'development');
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
      for (const [path, status] of [
        ['/json', 200],
        ['/send', 200],
        ['/error', 500],
      ] as const) {
        const response = await fetch(`http://127.0.0.1:${String(port)}${path}`);
        expect(response.status, path).toBe(status);
        bodies.push(await response.text());
      }
      // finalhandler logs after it has answered, so the response can arrive first.
      for (let tries = 0; tries < 200 && errors.mock.calls.length === 0; tries++) {
        await new Promise((done) => setTimeout(done, 5));
      }
      expect(errors).toHaveBeenCalled();
      bodies.push(errors.mock.calls.map((call) => util.format(...(call as unknown[]))).join(''));
    } finally {
      errors.mockRestore();
      await new Promise((done) => server.close(done));
    }
    return bodies;
  },
  'safe-stable-stringify, fast-safe-stringify, flatted': (v) => {
    const circular: Record<string, unknown> = { token: v };
    circular['self'] = circular;
    return [
      safeStableStringify(circular) ?? '',
      fastSafeStringify(circular),
      flattedStringify(circular),
    ];
  },
  'yaml and js-yaml': (v) => [
    yaml.stringify({ token: v }),
    jsYaml.dump({ token: v }, { skipInvalid: true }),
  ],
  'lodash: cloneDeep, toString, template, merge': (v) => {
    // A deep clone copies the prototype but not the private state, so every
    // renderer refuses it rather than reading anything: unusable, not leaky.
    // What is left to render are its own properties. lodash reads `length` to
    // tell an array from an object, which a cleared value refuses, so the clone
    // itself throws for one.
    const rendered = [
      _.toString(v),
      _.template('<%= t %>')({ t: v }),
      JSON.stringify(_.merge({}, { token: v })),
    ];
    let clone: { token: unknown };
    try {
      clone = _.cloneDeep({ token: v });
    } catch (error) {
      // No clone, so nothing of one to render.
      expect(error).toBeInstanceOf(ClearedSensitiveValueError);
      return rendered;
    }
    if (clone.token instanceof SensitiveString || clone.token instanceof ApiKey) {
      expect(() => String(clone.token)).toThrow(TypeError);
      expect(() => JSON.stringify(clone)).toThrow(TypeError);
    }
    return [JSON.stringify(Object.entries(clone.token as object)), ...rendered];
  },
};

afterAll(() => {
  log4js.shutdown();
});

describe.each(SHAPES)('the leak matrix, for a %s', (shape, make, marker) => {
  for (const [group, sinks] of [
    ['the runtime', RUNTIME],
    ['third parties', THIRD_PARTY],
  ] as const) {
    describe(group, () => {
      for (const [name, sink] of Object.entries(sinks)) {
        it(name, async () => {
          const returned = await sink(make());
          const outputs = Array.isArray(returned) ? returned : [returned];

          outputs.forEach((output, index) => {
            const where = `${shape}: ${name}${outputs.length > 1 ? ` [${String(index)}]` : ''}`;
            if (PRINT) {
              const text =
                typeof output === 'string' ? output : Buffer.from(output).toString('latin1');
              process.stderr.write(`\n[${where}]\n${text.slice(0, 1_500)}\n`);
            }
            expectClean(output, where);
            expectRendered(output, marker, where);
          });
        });
      }
    });
  }
});

// What Node itself prints for a value nobody caught, in a process that dies of
// it. Built packages only, since the child loads them by path; lite is loaded
// through core's own resolution so the child holds one copy of the class. The
// canary reaches the child through its environment, never its source, which Node
// echoes when a line throws. CI builds before it tests, so there a missing build
// fails rather than skipping.
const coreDist = resolve(__dirname, '../../dist/index.js');
const built = existsSync(coreDist);

describe.skipIf(!built && process.env['CI'] === undefined)(
  'what Node prints for a value nobody caught',
  () => {
    const make = [
      "const { createRequire } = require('node:module');",
      `const core = require(${JSON.stringify(coreDist)});`,
      `const lite = createRequire(${JSON.stringify(coreDist)})('@platform-sec/sensitive-string-lite');`,
      'const secret = process.env.LEAK_MATRIX_CANARY;',
      "const values = { plain: new core.SensitiveString(secret, 'credential', 'api_key'),",
      "  sealed: new core.SensitiveString(secret, 'credential', 'api_key', { sealed: true }),",
      "  lite: new (lite.createSensitive())(secret, 'credential', 'api_key') };",
      'const value = values[process.argv[1]];',
      "process.stdout.write('BUILT ' + (value instanceof lite.Sensitive) + '\\n');",
    ].join('\n');

    const run = (body: string, which: string): Promise<string> =>
      new Promise((done) => {
        execFile(
          process.execPath,
          ['-e', `${make}\n${body}`, which],
          { env: { ...process.env, LEAK_MATRIX_CANARY: CANARY } },
          (_error, stdout, stderr) => {
            done(`${stdout}${stderr}`);
          }
        );
      });

    for (const which of ['plain', 'sealed', 'lite']) {
      it(`a thrown value, an unhandled rejection and a thrown Error carrying it, ${which}`, async () => {
        expect(built, 'CI is set and core has no dist').toBe(true);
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
          // The child built the value, as an instance of the one class it loaded,
          // before it died.
          expect(output).toContain('BUILT true');
          expect(output).toMatch(/Node\.js v\d+/);
          expectClean(output, `uncaught, ${which}`);
        }
      });
    }
  }
);

// A debugger reads private fields: the inspector protocol's getProperties
// returns them, and a snapshot tool built on it (a live debugger, Datadog's
// Failed Test Replay) captures what it returns, several levels down. That is the
// one reader shown to reach an unsealed value's plaintext. A sealed value holds a
// box of ciphertext instead, which is what this pins, as deep as such a tool
// reads.
describe('what a debugger reads', () => {
  /** dd-trace's default snapshot depth is 3; one more level for margin. */
  const DEPTH = 4;

  interface Mirror {
    name: string;
    value?: {
      type: string;
      value?: unknown;
      objectId?: string;
      className?: string;
      subtype?: string;
    };
  }
  interface Read {
    /** The value's own private fields, as the protocol names them. */
    top: Mirror[];
    /** Every string found, to DEPTH levels, through own, internal and private properties. */
    strings: string[];
    /** Every typed array found, rebuilt from its indexed properties. */
    bytes: Buffer[];
  }

  const read = async (value: unknown): Promise<Read> => {
    const session = new Session();
    session.connect();
    const post = <T>(method: string, params: object): Promise<T> =>
      new Promise((done, fail) => {
        session.post(method, params, (error, result) => {
          if (error) {
            fail(error);
          } else {
            done(result as T);
          }
        });
      });
    const properties = (objectId: string) =>
      post<{ result: Mirror[]; internalProperties?: Mirror[]; privateProperties?: Mirror[] }>(
        'Runtime.getProperties',
        { objectId, ownProperties: true }
      );

    (globalThis as Record<string, unknown>)['__leakMatrixValue'] = value;
    try {
      const evaluated = await post<{ result: { objectId?: string } }>('Runtime.evaluate', {
        expression: 'globalThis.__leakMatrixValue',
      });
      const root = evaluated.result.objectId;
      if (root === undefined) {
        throw new Error('no object id');
      }
      const found: Read = { top: [], strings: [], bytes: [] };

      const walk = async (objectId: string, level: number): Promise<void> => {
        const got = await properties(objectId);
        if (level === 0) {
          found.top = got.privateProperties ?? [];
        }
        const all = [
          ...got.result,
          ...(got.internalProperties ?? []),
          ...(got.privateProperties ?? []),
        ];
        for (const { name, value: mirror } of all) {
          if (name === '__proto__' || mirror === undefined) continue;
          if (mirror.type === 'string' && typeof mirror.value === 'string') {
            found.strings.push(mirror.value);
          }
          if (mirror.objectId === undefined || level + 1 >= DEPTH) continue;
          if (mirror.subtype === 'typedarray') {
            const indexed = (await properties(mirror.objectId)).result
              .filter((entry) => /^\d+$/.test(entry.name))
              .map((entry) => Number(entry.value?.value));
            found.bytes.push(Buffer.from(indexed));
          } else if (mirror.type === 'object') {
            await walk(mirror.objectId, level + 1);
          }
        }
      };

      await walk(root, 0);
      return found;
    } finally {
      delete (globalThis as Record<string, unknown>)['__leakMatrixValue'];
      session.disconnect();
    }
  };

  it('reads an unsealed value: a documented limitation, the reason to seal', async () => {
    const { strings } = await read(new SensitiveString(CANARY, 'credential', 'api_key'));
    // Also the control for the walk below: it does reach a private field's string.
    expect(strings).toContain(CANARY);
  });

  it('reads only ciphertext from a sealed one, at any depth it reaches', async () => {
    for (const value of [
      new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true }),
      SensitiveString.fromBuffer(Buffer.from(CANARY), 'credential', 'api_key'),
    ]) {
      const { top, strings, bytes } = await read(value);

      expect(top.find((entry) => entry.name === '#value')?.value?.type).toBe('undefined');
      expect(top.find((entry) => entry.name === '#box')?.value?.className).toBe('Box');
      // The box's bytes were reached and rebuilt, so the walk went inside it.
      expect(bytes.some((chunk) => chunk.length > CANARY.length)).toBe(true);
      expectClean(strings.join('\n'), 'debugger, sealed, strings');
      for (const chunk of bytes) {
        expectClean(chunk, 'debugger, sealed, bytes');
      }
    }
  });
});
