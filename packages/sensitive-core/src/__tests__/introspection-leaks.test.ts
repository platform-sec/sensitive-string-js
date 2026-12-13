/**
 * The leak matrix's sibling for the runtime paths that copy or record a value
 * without rendering it: the structured clone algorithm (`structuredClone`, a
 * port's or a worker's `postMessage`, `workerData`, `v8.serialize`, a fork
 * under `serialization: 'advanced'`, a performance mark's `detail`), a fork's
 * default JSON channel, and
 * `node:diagnostics_channel`, which hands a subscriber the request an HTTP
 * client is about to send.
 *
 * Every path is run first with a raw string, the control: what the path
 * records must contain the canary, or a cell that sees nothing would pass for
 * having been clean. Then with each shape of the leak matrix, where what is
 * recorded must hold neither the plaintext nor its hex or base64 forms, and
 * must say something about the value (its redaction or its label), unless the
 * path refused it, in which case the refusal is named and must be clean too.
 *
 * What the clone algorithm does with a value: it copies own enumerable
 * properties and nothing else, so a value arrives as `{ klass, label }`, a
 * plain object with no `reveal()`. Not a leak, but a silent loss: the worker
 * handoff (`toWorkerPayload()`) is the way across.
 *
 * What the diagnostics cells find: a value handed to Node's `http` or `fetch`
 * is rendered by the client before any channel sees it, so a subscriber records
 * the redaction; undici's own `request()` refuses it. An integration of ours
 * reveals into the client's request, and the client publishes that request:
 * a subscriber to `undici:request:create`, `undici:client:sendHeaders` or
 * `http.client.request.start` reads the plaintext for every shape that can be
 * revealed. That is the same reader as the destination and is pinned as a
 * documented limit, the way the leak matrix pins the debugger.
 *
 * Not covered: OpenTelemetry auto-instrumentation for pg, http and undici,
 * since none of `@opentelemetry/instrumentation-pg`, `-http` or `-undici` is in
 * the workspace. The diagnostics cells record everything such an
 * instrumentation can read from the channels it subscribes to.
 */

import { execFile, fork } from 'node:child_process';
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { existsSync } from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import type { ClientRequest } from 'node:http';
import { resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { PerformanceMark } from 'node:perf_hooks';
import * as util from 'node:util';
import * as v8 from 'node:v8';
import { BroadcastChannel, MessageChannel, Worker } from 'node:worker_threads';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createSensitive } from '@platform-sec/sensitive-string-lite';
import { SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_introspection_Q4m8';
/** As in the leak matrix: the plaintext, its hex, and its base64 at each alignment. */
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

const CTX = { name: 'introspection', reason: 'building a shape' };
const FACADE_MARKER = '[REDACTED:credential]';

/** The leak matrix's shapes, made fresh per cell. */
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

type Output = string | Uint8Array;

const asText = (output: Output): string =>
  typeof output === 'string' ? output : Buffer.from(output).toString('latin1');

function expectRendered(output: Output, marker: string, where: string): void {
  const text = asText(output);
  const mentions = [marker, encodeURIComponent(marker), 'api_key'];
  expect(
    mentions.some((mention) => text.includes(mention)),
    `${where}: the output never mentions the value`
  ).toBe(true);
}

function expectClean(output: Output, where: string): void {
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

/** The control's check: the path did record the plaintext it was given. */
function expectRecorded(outputs: Output[], where: string): void {
  expect(
    outputs.some((output) => Buffer.from(asText(output), 'latin1').includes(CANARY)),
    `${where}: the control never recorded the raw string, so the path records nothing`
  ).toBe(true);
}

function print(where: string, outputs: Output[]): void {
  if (PRINT) {
    process.stderr.write(
      `\n[${where}]\n${outputs.map((output) => asText(output).slice(0, 1_500)).join('\n--\n')}\n`
    );
  }
}

// Fixtures run under plain Node and import the package by name, which is core's
// `dist`. CI builds before it tests, so there a missing build fails rather than
// skipping, as the leak matrix's uncaught cells do.
const FIXTURES = resolve(__dirname, 'fixtures');
const built = existsSync(resolve(__dirname, '../../dist/index.js'));
const needsBuild = !built && process.env['CI'] === undefined;

/**
 * A path takes a value and returns what it recorded, each part checked on its
 * own, so one part that renders cannot cover for another that rendered nothing.
 */
type Path = (value: unknown) => Output[] | Promise<Output[]>;

const holder = (value: unknown) => ({ token: value, list: [value] });
const rendered = (received: unknown): Output[] => [
  JSON.stringify(received) ?? 'undefined',
  util.inspect(received, { depth: null, showHidden: true, getters: true }),
];

function viaPort(value: unknown): Promise<Output[]> {
  return new Promise((done) => {
    const { port1, port2 } = new MessageChannel();
    const received: unknown[] = [];
    port2.on('message', (message: unknown) => {
      received.push(message);
      if (received.length === 2) {
        port1.close();
        port2.close();
        done(received.flatMap(rendered));
      }
    });
    port1.postMessage(value);
    port1.postMessage(holder(value));
  });
}

function viaBroadcast(value: unknown): Promise<Output[]> {
  return new Promise((done) => {
    const name = `introspection-${String(Math.random())}`;
    const sender = new BroadcastChannel(name);
    const receiver = new BroadcastChannel(name);
    receiver.onmessage = (event) => {
      sender.close();
      receiver.close();
      done(rendered((event as MessageEvent).data));
    };
    sender.postMessage(holder(value));
  });
}

const IN_PROCESS: Record<string, Path> = {
  'structuredClone(value)': (value) => rendered(structuredClone(value)),
  'structuredClone of an object holding one': (value) => rendered(structuredClone(holder(value))),
  'v8.serialize, the bytes': (value) => [v8.serialize(value), v8.serialize(holder(value))],
  'v8.deserialize of v8.serialize': (value) => [
    ...rendered(v8.deserialize(v8.serialize(value))),
    ...rendered(v8.deserialize(v8.serialize(holder(value)))),
  ],
  'MessageChannel port postMessage, the value and an object holding it': viaPort,
  'BroadcastChannel postMessage': viaBroadcast,
  // The timeline keeps a clone of a mark's detail for any observer to read later.
  'performance.mark detail, read back from the timeline': (value) => {
    const name = `introspection-${String(Math.random())}`;
    performance.mark(name, { detail: holder(value) });
    const entries = performance.getEntriesByName(name);
    performance.clearMarks(name);
    expect(entries).toHaveLength(1);
    return entries.flatMap((entry) => rendered((entry as PerformanceMark).detail));
  },
};

/** What `introspect-echo.mjs` replies with. */
interface Echo {
  readonly source: string;
  readonly json: string;
  readonly inspect: string;
  readonly isInstance: boolean;
  readonly hasReveal: boolean;
}

const echoParts = (echoes: Echo[]): Output[] => echoes.flatMap((echo) => [echo.json, echo.inspect]);

/** Every echo of a wrapped shape arrived as something other than a value. */
function expectNoValueArrived(echoes: Echo[], where: string): void {
  for (const echo of echoes) {
    expect(echo.isInstance, `${where}: ${echo.source}`).toBe(false);
    expect(echo.hasReveal, `${where}: ${echo.source}`).toBe(false);
  }
}

function inWorker(options: { workerData?: unknown; messages?: unknown[] }): Promise<Echo[]> {
  return new Promise((done, fail) => {
    const expected = (options.workerData === undefined ? 0 : 1) + (options.messages?.length ?? 0);
    const worker = new Worker(resolve(FIXTURES, 'introspect-echo.mjs'), {
      ...(options.workerData === undefined ? {} : { workerData: options.workerData }),
    });
    const echoes: Echo[] = [];
    worker.on('message', (echo: Echo) => {
      echoes.push(echo);
      if (echoes.length === expected) {
        void worker.terminate().then(() => done(echoes));
      }
    });
    worker.once('error', fail);
    for (const message of options.messages ?? []) {
      worker.postMessage(message);
    }
  });
}

function inFork(serialization: 'json' | 'advanced', messages: unknown[]): Promise<Echo[]> {
  return new Promise((done, fail) => {
    const child = fork(resolve(FIXTURES, 'introspect-echo.mjs'), [], {
      serialization,
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
    });
    const echoes: Echo[] = [];
    child.on('message', (echo: Echo) => {
      if (echo.source === 'ready') {
        for (const message of messages) {
          child.send(message as string);
        }
        return;
      }
      echoes.push(echo);
      if (echoes.length === messages.length) {
        child.kill();
        done(echoes);
      }
    });
    child.once('error', fail);
    child.once('exit', (code) => {
      if (echoes.length < messages.length) {
        fail(new Error(`the child exited with ${String(code)} before replying`));
      }
    });
  });
}

/**
 * The boundary paths, each returning what the far side reported. A wrapped
 * shape's echoes are also held to `expectNoValueArrived`.
 */
const BOUNDARY: Record<string, (value: unknown) => Promise<Echo[]>> = {
  'Worker postMessage': (value) => inWorker({ messages: [value, holder(value)] }),
  workerData: (value) => inWorker({ workerData: holder(value) }),
  'workerData, the value itself': (value) => inWorker({ workerData: value }),
  "fork, serialization: 'advanced'": (value) => inFork('advanced', [value, holder(value)]),
  'fork, the default json serialization': (value) => inFork('json', [value, holder(value)]),
};

// The client-side channels, and what an instrumentation reads off each: the
// headers and body, and the message inspected, as a subscriber that keeps the
// message and logs it would print it. The server is the destination, a
// different process in a real deployment, so no server-side channel is read.
const CHANNELS: Record<string, (message: never) => Output[]> = {
  'http.client.request.start': ({ request }: { request: ClientRequest }) => [
    `${request.method} ${request.path}`,
    util.inspect(request.getHeaders(), { depth: 4 }),
    util.inspect(request, { depth: 2 }),
  ],
  'http.client.response.finish': ({ request }: { request: ClientRequest }) => [
    (request as unknown as { _header?: string | null })._header ?? '',
  ],
  'net.client.socket': ({ socket }: { socket: unknown }) => [util.inspect(socket, { depth: 1 })],
  'undici:request:create': ({ request }: { request: Record<string, unknown> }) => [
    `${String(request['method'])} ${String(request['origin'])}${String(request['path'])}`,
    util.inspect(request['headers']),
    util.inspect(request, { depth: 2 }),
  ],
  'undici:client:sendHeaders': ({ headers }: { headers: string }) => [headers],
  'undici:request:bodySent': ({ request }: { request: Record<string, unknown> }) => [
    util.inspect(request['body']),
  ],
};

let origin = '';
const server = createServer((request, response) => {
  request.resume();
  request.on('end', () => response.end('{"ok":true}'));
});

/** Run `send` with a subscriber on every client channel, and return what each recorded. */
async function recording(send: () => Promise<void>): Promise<Record<string, Output[]>> {
  const records: Record<string, Output[]> = {};
  const handlers = Object.entries(CHANNELS).map(([channel, read]) => {
    const handler = (message: unknown) => {
      (records[channel] ??= []).push(...read(message as never));
    };
    subscribe(channel, handler);
    return [channel, handler] as const;
  });
  try {
    await send();
  } finally {
    for (const [channel, handler] of handlers) {
      unsubscribe(channel, handler);
    }
  }
  return records;
}

/**
 * Node's clients with no integration of ours: the value as a header, in the
 * query and in a JSON body, the way a caller who forgot to reveal sends it.
 */
const CLIENTS: Record<string, (value: unknown) => Promise<void>> = {
  'node:http request': (value) =>
    new Promise((done, fail) => {
      const body = JSON.stringify({ token: value });
      const request = httpRequest(
        `${origin}/charges?trace=${encodeURIComponent(String(value))}`,
        {
          method: 'POST',
          headers: { authorization: value as string, 'content-type': 'application/json' },
        },
        (response) => {
          response.resume();
          response.on('end', done);
        }
      );
      request.once('error', fail);
      request.end(body);
    }),
  'global fetch': async (value) => {
    const response = await fetch(`${origin}/charges?trace=${encodeURIComponent(String(value))}`, {
      method: 'POST',
      headers: { authorization: value as string, 'content-type': 'application/json' },
      body: JSON.stringify({ token: value }),
    });
    await response.text();
  },
};

/** The channels each client publishes the request on, every one of which the control must reach. */
const CARRIERS: Record<string, string[]> = {
  'node:http request': ['http.client.request.start', 'http.client.response.finish'],
  'global fetch': ['undici:request:create', 'undici:client:sendHeaders'],
};

beforeAll(async () => {
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  origin = `http://127.0.0.1:${String((server.address() as { port: number }).port)}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((done) => server.close(done));
});

describe('the structured clone algorithm, in-process', () => {
  for (const [name, path] of Object.entries(IN_PROCESS)) {
    describe(name, () => {
      it('control: a raw string is recorded', async () => {
        const outputs = await path(CANARY);
        print(`control: ${name}`, outputs);
        expectRecorded(outputs, name);
      });

      it.each(SHAPES)('%s', async (shape, make, marker) => {
        const outputs = await path(make());
        outputs.forEach((output, index) => {
          const where = `${shape}: ${name} [${String(index)}]`;
          print(where, [output]);
          expectClean(output, where);
          expectRendered(output, marker, where);
        });
      });
    });
  }

  // What arrives is the value's own enumerable properties, no more: not an
  // instance, no `reveal()`, so nothing on the far side can read it.
  it.each(SHAPES)('a clone of a %s is { klass, label } and nothing else', (_shape, make) => {
    expect(structuredClone(make())).toStrictEqual({ klass: 'credential', label: 'api_key' });
  });
});

describe.skipIf(needsBuild)('across a thread or a process, through a real boundary', () => {
  for (const [name, path] of Object.entries(BOUNDARY)) {
    describe(name, () => {
      it('control: a raw string is recorded', async () => {
        expect(built, 'CI is set and core has no dist').toBe(true);
        const outputs = echoParts(await path(CANARY));
        print(`control: ${name}`, outputs);
        expectRecorded(outputs, name);
      });

      it.each(SHAPES)('%s', async (shape, make, marker) => {
        const echoes = await path(make());
        expect(echoes.length, `${shape}: ${name}`).toBeGreaterThan(0);
        expectNoValueArrived(echoes, `${shape}: ${name}`);
        echoParts(echoes).forEach((output, index) => {
          const where = `${shape}: ${name} [${String(index)}]`;
          print(where, [output]);
          expectClean(output, where);
          expectRendered(output, marker, where);
        });
      });
    });
  }
});

describe('diagnostics_channel, with no integration of ours', () => {
  for (const [name, send] of Object.entries(CLIENTS)) {
    describe(name, () => {
      it('control: a raw string reaches every channel that carries the request', async () => {
        const records = await recording(() => send(CANARY));
        print(`control: ${name}`, Object.values(records).flat());
        for (const channel of CARRIERS[name] ?? []) {
          expectRecorded(records[channel] ?? [], `${name}: ${channel}`);
        }
      });

      it.each(SHAPES)('%s', async (shape, make, marker) => {
        const records = await recording(() => send(make()));
        for (const channel of CARRIERS[name] ?? []) {
          expect(
            records[channel],
            `${shape}: ${name}: ${channel} was never published`
          ).toBeDefined();
        }
        for (const [channel, outputs] of Object.entries(records)) {
          outputs.forEach((output, index) => {
            const where = `${shape}: ${name}: ${channel} [${String(index)}]`;
            print(where, [output]);
            expectClean(output, where);
          });
        }
        // The client rendered the value before publishing, so the channels that
        // carry the request carry its redaction.
        for (const channel of CARRIERS[name] ?? []) {
          expectRendered(
            (records[channel] ?? []).map(asText).join('\n'),
            marker,
            `${shape}: ${channel}`
          );
        }
      });
    });
  }
});

/** What `diagnostics-introspect.mjs` reports per shape. */
interface DiagnosticsReport {
  readonly records: { channel: string; parts: string[] }[];
  readonly error: { name: string; code?: string; message: string } | null;
}

function runDiagnostics(client: string): Promise<Record<string, DiagnosticsReport>> {
  return new Promise((done, fail) => {
    execFile(
      process.execPath,
      [resolve(FIXTURES, 'diagnostics-introspect.mjs'), client],
      { env: { ...process.env, INTROSPECT_CANARY: CANARY }, timeout: 60_000 },
      (error, stdout, stderr) => {
        const line = stdout.split('\n').find((candidate) => candidate.startsWith('REPORT '));
        if (line === undefined) {
          fail(new Error(`${client}: no report (${String(error?.message)}): ${stderr}`));
          return;
        }
        done(JSON.parse(line.slice('REPORT '.length)) as Record<string, DiagnosticsReport>);
      }
    );
  });
}

/**
 * The clients core cannot load in-process, and what a wrapped shape is expected
 * to come to: `refused` names the error the call ends in before anything is
 * published, and `carriers` the channels a revealed value is read from.
 */
const CHILD_CLIENTS: Record<
  string,
  { carriers: string[]; refused?: string; integration: boolean }
> = {
  'undici.request': {
    carriers: ['undici:request:create', 'undici:client:sendHeaders'],
    // undici fails closed on a header that is not a string, before it builds a request.
    refused: 'InvalidArgumentError',
    integration: false,
  },
  'sensitive-undici sensitiveRequest': {
    carriers: [
      'undici:request:create',
      'undici:client:sendHeaders',
      'undici:request:bodyChunkSent',
    ],
    integration: true,
  },
  'sensitive-fetch sensitiveFetch': {
    carriers: ['undici:request:create', 'undici:client:sendHeaders'],
    integration: true,
  },
  'sensitive-axios over node:http': {
    carriers: ['http.client.request.start', 'http.client.response.finish'],
    integration: true,
  },
};

/** The refusal an integration answers a shape with that it cannot or must not reveal. */
const INTEGRATION_REFUSALS: Record<string, string> = {
  cleared: 'ClearedSensitiveValueError',
  // The HTTP integrations take `SensitiveString` values only.
  'createSensitive() class': 'NotSensitiveStringError',
};

describe.skipIf(needsBuild)('diagnostics_channel, undici and our integrations, in a child', () => {
  const reports = new Map<string, Record<string, DiagnosticsReport>>();

  beforeAll(async () => {
    if (!built) return;
    const entries = await Promise.all(
      Object.keys(CHILD_CLIENTS).map(
        async (client) => [client, await runDiagnostics(client)] as const
      )
    );
    for (const [client, report] of entries) {
      reports.set(client, report);
    }
  }, 120_000);

  const recordsOf = (report: DiagnosticsReport, channel: string): string[] =>
    report.records.filter((record) => record.channel === channel).flatMap((record) => record.parts);

  for (const [client, { carriers, refused, integration }] of Object.entries(CHILD_CLIENTS)) {
    describe(client, () => {
      const reportFor = (shape: string): DiagnosticsReport => {
        expect(built, 'CI is set and core has no dist').toBe(true);
        const report = reports.get(client)?.[shape];
        expect(report, `${client}: no report for ${shape}`).toBeDefined();
        return report as DiagnosticsReport;
      };

      it('control: a raw string reaches every channel that carries the request', () => {
        const report = reportFor('raw string');
        expect(report.error).toBeNull();
        for (const channel of carriers) {
          expectRecorded(recordsOf(report, channel), `${client}: ${channel}`);
        }
      });

      for (const [shape, , marker] of SHAPES) {
        const refusal = integration ? INTEGRATION_REFUSALS[shape] : refused;

        if (refusal !== undefined) {
          it(`${shape}: refused with ${refusal}, before any channel records it`, () => {
            const report = reportFor(shape);
            expect(report.error?.name).toBe(refusal);
            expectClean(JSON.stringify(report.error), `${shape}: ${client}: the error`);
            for (const { channel, parts } of report.records) {
              parts.forEach((part) => expectClean(part, `${shape}: ${client}: ${channel}`));
            }
            for (const channel of carriers) {
              expect(recordsOf(report, channel), `${shape}: ${channel}`).toEqual([]);
            }
            print(`${shape}: ${client}`, [JSON.stringify(report.error)]);
            // What a refusal says about the value is its error: a cleared one
            // names it by its label, the others name the class or the header.
            if (integration && shape === 'cleared') {
              expectRendered(JSON.stringify(report.error), marker, `${shape}: ${client}`);
            }
          });
          continue;
        }

        // A documented limit, not a defect: the integration reveals toward the
        // destination, and the client publishes the request it is about to send.
        // Any subscriber, an APM agent's undici or http instrumentation among
        // them, reads the plaintext the destination receives, sealed or not.
        // Nothing the library holds is involved by then: it is a string in the
        // client's request. Pinned so a change in what Node or undici publishes,
        // or in how the integration reveals, shows here.
        it(`${shape}: revealed by the integration, read by a subscriber: a documented limit`, () => {
          const report = reportFor(shape);
          expect(report.error).toBeNull();
          for (const channel of carriers) {
            expectRecorded(recordsOf(report, channel), `${shape}: ${client}: ${channel}`);
          }
        });
      }
    });
  }
});
