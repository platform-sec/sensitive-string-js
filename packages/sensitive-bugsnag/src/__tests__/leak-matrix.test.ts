/**
 * The leak matrix for this package: each shape of sensitive value, and a raw
 * secret beside one, put through every capture path `@bugsnag/node` has, with
 * the package installed as its README says, against the real SDK delivering to
 * a server on loopback.
 *
 * A cell asserts that the plaintext, and its hex and base64 forms, never reach
 * what the SDK sent or logged, and that the output does mention the value (its
 * redaction or its label, or a censor for the raw row), so a cell whose capture
 * came back empty fails rather than passing for having seen nothing.
 *
 * Each column has a control: the raw canary through the same path with no
 * integration installed, which must arrive. A column whose control does not
 * arrive is a path the SDK does not capture, and the control pins that instead,
 * so the day the SDK starts capturing it this file fails.
 *
 * Where a raw secret is known to get through, the cell asserts that it does and
 * names why: the leak is pinned rather than hidden, and fixing it fails the pin.
 *
 * `LEAK_MATRIX_PRINT=1` prints what each cell captured.
 */

import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

import type { Client, Event } from '@bugsnag/js';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { describe, expect, it } from 'vitest';

import { withSensitiveScrubbing, type BugsnagConfig } from '../install.js';
import { createClient, notify, startEndpoint, type Endpoint } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_bugsnag_matrix_P4x9';

/**
 * The plaintext and its encodings, as the core leak matrix searches them: each
 * base64 alignment is the encoding of the canary's whole 3-byte groups at that
 * alignment, so no character of a needle depends on what surrounds the value.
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
const API_KEY = '0'.repeat(32);

/**
 * Lite, as core's own `dist` resolves it. The suite loads core through its
 * built package, so importing lite by name would load its source as a second
 * copy, which the copy brand refuses.
 */
const coreEntry = createRequire(__filename).resolve('@platform-sec/sensitive-string-core');
const { createSensitive } = createRequire(coreEntry)(
  '@platform-sec/sensitive-string-lite'
) as typeof import('@platform-sec/sensitive-string-lite');

const ApiKey = createSensitive({
  policies: {
    credential: {
      name: 'credential',
      redact: () => '[api-key]',
      requireConstantTimeEquals: true,
    },
  },
});

const CTX = { name: 'bugsnag-leak-matrix', reason: 'building a shape' };
const FACADE_MARKER = '[REDACTED:credential]';

/** One shape of value, made fresh per cell, and the redaction it renders. */
const SHAPES: [string, () => unknown, string][] = [
  ['SensitiveString', () => new SensitiveString(CANARY, 'credential', 'api_key'), FACADE_MARKER],
  [
    'sealed',
    () => new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true }),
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
  ['createSensitive() class', () => new ApiKey(CANARY, 'credential', 'api_key'), '[api-key]'],
  [
    'cleared',
    () => {
      const value = new SensitiveString(CANARY, 'credential', 'api_key');
      value.clear(CTX);
      return value;
    },
    FACADE_MARKER,
  ],
];

/** What the raw row is rendered as: Bugsnag's encoder censor, or this package's. */
const CENSORS = ['[REDACTED]', '[SCRUBBED]'];

function expectRendered(output: string, markers: readonly string[], where: string): void {
  const mentions = [...markers, ...markers.map(encodeURIComponent), 'api_key'];
  expect(
    mentions.some((mention) => output.includes(mention)),
    `${where}: the output never mentions the value`
  ).toBe(true);
}

function expectClean(output: string, where: string): void {
  for (const form of FORMS) {
    expect(output, where).not.toContain(form);
  }
}

/**
 * A delivered body with each stack frame's surrounding source taken out.
 * `sendCode` is on by default and ships the lines around every frame, which
 * here are this file's own lines; a mention of the value is looked for in what
 * the SDK captured at runtime, never in the source that happened to be nearby.
 * The canary is still searched for in the whole body.
 */
function withoutSource(body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), (key, value: unknown) =>
      key === 'code' ? undefined : value
    );
  } catch {
    return body;
  }
}

function render(value: unknown): string {
  return String(value);
}

/** What one cell has to work with. */
interface Kit {
  readonly client: Client;
  /** The handler `@bugsnag/node` installed for a process event, found by difference. */
  handler(name: ProcessEvent): (reason: unknown) => Promise<void>;
}

/** Drive a value through a path, and wait until whatever it delivers has arrived. */
type Drive = (kit: Kit, value: unknown) => Promise<void>;
/** The same, for the raw canary. */
type RawDrive = (kit: Kit, canary: string) => Promise<void>;

interface Column {
  readonly name: string;
  /** Put a value where this path captures it. Used for every shape, and the control. */
  readonly place: Drive;
  /**
   * Put the raw canary where this package's key or URL scrubbing should catch
   * it. A string says why the path has no such position.
   */
  readonly raw: RawDrive | string;
  /** Set when the raw row is a known leak: the cell asserts it and says why. */
  readonly rawLeaks?: string;
  /** Set when the SDK does not capture this path: the control asserts that. */
  readonly notCaptured?: string;
  /** Config the path needs, merged under the scrubbing. */
  readonly config?: Partial<BugsnagConfig>;
}

/** Notify an error and wait for the delivery. */
async function boom(client: Client): Promise<void> {
  await notify(client, new Error('boom'));
}

/** A framework plugin's request, attached the way `@bugsnag/plugin-express` does: first. */
function attachRequest(client: Client, request: Record<string, unknown>): void {
  (client.addOnError as (fn: (event: Event) => void, front: boolean) => void)((event) => {
    event.request = { ...event.request, ...request };
    event.addMetadata('request', request);
  }, true);
}

const COLUMNS: Column[] = [
  {
    name: 'an error with the value interpolated in its message',
    place: async ({ client }, v) => {
      await notify(client, new Error(`request failed for ${render(v)}`));
    },
    raw: 'a message has no key; the value was rendered before the SDK saw it',
  },
  {
    name: 'an error with the value as a property',
    place: async ({ client }, v) => {
      await notify(client, Object.assign(new Error('boom'), { authorization: v, token: v }));
    },
    raw: async ({ client }, canary) => {
      await notify(client, Object.assign(new Error('boom'), { authorization: `Bearer ${canary}` }));
    },
    notCaptured: 'the event carries no own property of the error',
  },
  {
    name: 'an error cause that is an Error rendering the value',
    place: async ({ client }, v) => {
      await notify(
        client,
        new Error('outer', { cause: new Error(`inner failed for ${render(v)}`) })
      );
    },
    raw: 'a cause message has no key',
  },
  {
    name: 'an error cause that is the value itself',
    place: async ({ client }, v) => {
      await notify(client, new Error('outer', { cause: v }));
    },
    raw: async ({ client }, canary) => {
      await notify(
        client,
        new Error('outer', { cause: { authorization: `Bearer ${canary}`, password: canary } })
      );
    },
  },
  {
    name: 'notify() handed the value rather than an Error',
    place: async ({ client }, v) => {
      await new Promise<void>((done) => {
        client.notify(v as Error, undefined, () => done());
      });
    },
    raw: async ({ client }, canary) => {
      await new Promise<void>((done) => {
        client.notify({ authorization: `Bearer ${canary}` } as never, undefined, () => done());
      });
    },
  },
  {
    name: 'a manual breadcrumb, message and metadata',
    place: async ({ client }, v) => {
      client.leaveBreadcrumb(`login ${render(v)}`, { token: v, list: [v] });
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      client.leaveBreadcrumb('login', { authorization: `Bearer ${canary}`, password: canary });
      await boom(client);
    },
  },
  {
    name: 'a console breadcrumb',
    place: async ({ client }, v) => {
      // eslint-disable-next-line no-console -- the path under test is the console
      console.log('login', v, { token: v });
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      // eslint-disable-next-line no-console -- the path under test is the console
      console.log('login', { authorization: `Bearer ${canary}`, password: canary });
      await boom(client);
    },
    rawLeaks:
      'the console plugin turns an object argument into a JSON string before any callback ' +
      'runs, so no key is left for the denylist or redactedKeys to match',
  },
  {
    name: 'client metadata',
    place: async ({ client }, v) => {
      client.addMetadata('auth', { token: v, nested: { list: [v] } });
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      client.addMetadata('auth', { authorization: `Bearer ${canary}`, client_secret: canary });
      await boom(client);
    },
  },
  {
    name: 'metadata from the config, and from an onError in the config',
    place: async ({ client }) => {
      await boom(client);
    },
    raw: async ({ client }) => {
      await boom(client);
    },
  },
  {
    name: 'a feature flag variant',
    place: async ({ client }, v) => {
      client.addFeatureFlag('rendered', render(v));
      client.addFeatureFlag('as-given', v as string);
      await boom(client);
    },
    raw: 'a variant has no key',
  },
  {
    name: 'the user',
    place: async ({ client }, v) => {
      client.setUser('u1', `${render(v)}@x.test`, v as string);
      await boom(client);
    },
    raw: 'the user is three fixed fields with no key to deny',
  },
  {
    name: 'the context, set from a route',
    place: async ({ client }, v) => {
      client.setContext(`/pay?q=${render(v)}&page=2`);
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      client.setContext(`/pay?token=${canary}&page=2`);
      await boom(client);
    },
  },
  {
    name: 'request headers, url, query and body, as a framework plugin attaches them',
    place: async ({ client }, v) => {
      attachRequest(client, {
        url: `http://127.0.0.1/pay?q=${render(v)}`,
        headers: { 'x-api-key': v },
        query: { q: v },
        body: { apiKey: v, nested: [v] },
      });
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      attachRequest(client, {
        url: `http://127.0.0.1/pay?token=${canary}&page=2`,
        path: '/pay',
        headers: { authorization: `Bearer ${canary}`, cookie: `session=${canary}` },
        query: { token: canary },
        body: { password: canary, client_secret: canary },
        referer: `http://127.0.0.1/from?access_token=${canary}`,
      });
      await boom(client);
    },
  },
  {
    name: 'an onError added with addOnError after start',
    place: async ({ client }, v) => {
      client.addOnError((event) => {
        event.addMetadata('late', { token: v });
        event.context = `/pay?token=${render(v)}`;
      });
      await boom(client);
    },
    raw: async ({ client }, canary) => {
      client.addOnError((event) => {
        event.context = `/pay?token=${canary}`;
      });
      await boom(client);
    },
    rawLeaks:
      'addOnError appends after the config callbacks, so it runs after the scrubber, and ' +
      'redactedKeys does not reach the context',
  },
  {
    name: 'a per-notify onError',
    place: async ({ client }, v) => {
      await notify(client, new Error('boom'), (event) => {
        event.addMetadata('late', { token: v });
        event.context = `/pay?token=${render(v)}`;
        return true;
      });
    },
    raw: async ({ client }, canary) => {
      await notify(client, new Error('boom'), (event) => {
        event.context = `/pay?token=${canary}`;
        return true;
      });
    },
    rawLeaks: 'the per-notify callback runs last, the gap the README names',
  },
  {
    name: 'an onError given to contextualize()',
    place: async ({ client }, v) => {
      await contextualized(client, (event) => {
        event.addMetadata('late', { token: v });
        event.context = `/pay?token=${render(v)}`;
      });
    },
    raw: async ({ client }, canary) => {
      await contextualized(client, (event) => {
        event.context = `/pay?token=${canary}`;
      });
    },
    rawLeaks:
      'contextualize() clones the client and appends its onError after the scrubber, ' +
      'the same position as addOnError',
  },
  {
    name: 'the unhandled rejection handler, sent and logged',
    place: async (kit, v) => {
      await kit.handler('unhandledRejection')(v);
    },
    raw: async (kit, canary) => {
      await kit.handler('unhandledRejection')({ authorization: `Bearer ${canary}` });
    },
    rawLeaks:
      "the default onUnhandledRejection logs util.inspect of the reason through the SDK's " +
      'logger, which no callback sees',
  },
  {
    name: 'a session payload',
    place: async ({ client }, v) => {
      client.setUser('u1', `${render(v)}@x.test`, v as string);
      await session(client);
    },
    raw: 'a session payload has no application data on Node',
    notCaptured: 'the Node session payload carries no user, measured',
    config: { sessionSummaryInterval: 20 } as Partial<BugsnagConfig>,
  },
];

/** The config column's own values, set per cell through the config. */
function columnConfig(column: Column, value: unknown, raw: boolean): Partial<BugsnagConfig> {
  if (column.name !== 'metadata from the config, and from an onError in the config') {
    return column.config ?? {};
  }
  const fields = raw
    ? { authorization: `Bearer ${value as string}`, api_key: value }
    : { token: value, list: [value] };
  return {
    metadata: { auth: fields },
    onError: (event: Event) => {
      event.addMetadata('handler', fields);
      return true;
    },
  };
}

/** Run a callback under contextualize() and notify from inside it. */
async function contextualized(client: Client, onError: (event: Event) => void): Promise<void> {
  const contextualize = client.getPlugin('contextualize') as (
    fn: () => void,
    onError: (event: Event) => void
  ) => void;
  await new Promise<void>((done) => {
    contextualize(() => {
      const current = (
        client as unknown as { _clientContext: { getStore(): Client | undefined } }
      )._clientContext.getStore();
      (current ?? client).notify(new Error('boom'), undefined, () => done());
    }, onError);
  });
}

/** Start a session and wait for the summary to be delivered. */
async function session(client: Client): Promise<void> {
  client.startSession();
  await new Promise((done) => setTimeout(done, 150));
}

/** Everything delivered and logged, and the same without the source lines. */
interface Captured {
  readonly all: string;
  readonly runtime: string;
  /** How many bodies the endpoint received. */
  readonly delivered: number;
}

const CONSOLE = ['log', 'debug', 'info', 'warn', 'error'] as const;
const PROCESS_EVENTS = ['unhandledRejection', 'uncaughtException'] as const;
type ProcessEvent = (typeof PROCESS_EVENTS)[number];
type Listener = (...args: unknown[]) => unknown;

function listenersOf(name: ProcessEvent): Listener[] {
  return (
    name === 'unhandledRejection'
      ? process.listeners('unhandledRejection')
      : process.listeners('uncaughtException')
  ) as Listener[];
}

/**
 * One cell: a fresh endpoint and client, the console silenced and restored, and
 * the process handlers the client installed removed again. Returns everything
 * the SDK delivered and logged.
 */
async function run(
  column: Column,
  drive: (kit: Kit) => Promise<void>,
  value: unknown,
  scrubbed: boolean,
  raw: boolean
): Promise<Captured> {
  const endpoint: Endpoint = await startEndpoint();
  const logs: string[] = [];
  const consoles = CONSOLE.map(
    (method) => [method, Object.getOwnPropertyDescriptor(console, method)] as const
  );
  const before = new Map(PROCESS_EVENTS.map((name) => [name, listenersOf(name)]));

  // Silenced before the client wraps them, so the console breadcrumb plugin
  // records each call and the test output stays free of the canary.
  for (const method of CONSOLE) {
    Object.defineProperty(console, method, {
      value: () => undefined,
      writable: true,
      configurable: true,
    });
  }

  try {
    const logger = Object.fromEntries(
      ['debug', 'info', 'warn', 'error'].map((level) => [
        level,
        (...args: unknown[]) => {
          logs.push(args.map((arg) => (arg instanceof Error ? arg.stack : String(arg))).join(' '));
        },
      ])
    );
    const base = {
      apiKey: API_KEY,
      releaseStage: 'production',
      logger,
      ...columnConfig(column, value, raw),
    } as BugsnagConfig;
    const client = createClient(endpoint, scrubbed ? withSensitiveScrubbing(base) : base);
    const handler = (name: ProcessEvent): ((reason: unknown) => Promise<void>) => {
      const found = listenersOf(name).find((listener) => !before.get(name)?.includes(listener));
      if (found === undefined) {
        throw new Error(`the client installed no ${name} handler`);
      }
      return found as (reason: unknown) => Promise<void>;
    };

    await drive({ client, handler });

    const bodies = endpoint.capture.bodies.map((entry) => entry.body);
    return {
      all: [...bodies, ...logs].join('\n'),
      runtime: [...bodies.map(withoutSource), ...logs].join('\n'),
      delivered: bodies.length,
    };
  } finally {
    for (const [method, descriptor] of consoles) {
      if (descriptor !== undefined) {
        Object.defineProperty(console, method, descriptor);
      }
    }
    for (const name of PROCESS_EVENTS) {
      for (const listener of listenersOf(name)) {
        if (!before.get(name)?.includes(listener)) {
          process.removeListener(name, listener);
        }
      }
    }
    await endpoint.close();
  }
}

function show(where: string, output: string): void {
  if (PRINT) {
    process.stderr.write(`\n[${where}]\n${output.slice(0, 6_000)}\n`);
  }
}

describe.each(COLUMNS)('the bugsnag leak matrix: $name', (column) => {
  // TEST-BUGSNAG-MATRIX-CONTROL
  it(
    column.notCaptured === undefined
      ? 'control: a raw canary with no integration arrives'
      : `control: a raw canary with no integration does not arrive (${column.notCaptured})`,
    async () => {
      const output = await run(column, (kit) => column.place(kit, CANARY), CANARY, false, true);
      show(`${column.name}: control`, output.runtime);
      if (column.notCaptured === undefined) {
        expect(output.runtime, `${column.name}: the path captured nothing`).toContain(CANARY);
      } else {
        // Something was delivered, so the canary's absence is the SDK leaving
        // this path out rather than the cell never reaching the endpoint.
        expect(output.delivered, `${column.name}: nothing was delivered`).toBeGreaterThan(0);
        expectClean(output.all, `${column.name}: control`);
      }
    }
  );

  for (const [shape, make, marker] of SHAPES) {
    // TEST-BUGSNAG-MATRIX-SHAPE
    it(`a ${shape} stays out${column.notCaptured === undefined ? ' and is rendered' : ''}`, async () => {
      const value = make();
      const output = await run(column, (kit) => column.place(kit, value), value, true, false);
      const where = `${column.name}: ${shape}`;
      show(where, output.runtime);
      expectClean(output.all, where);
      if (column.notCaptured === undefined) {
        expectRendered(output.runtime, [marker], where);
      }
    });
  }

  const raw = column.raw;
  if (typeof raw === 'string') {
    it.skip(`a raw secret beside them: no keyed position (${raw})`, () => undefined);
  } else if (column.rawLeaks !== undefined) {
    // TEST-BUGSNAG-MATRIX-PINNED
    it(`a raw secret under a denied key still arrives (pinned: ${column.rawLeaks})`, async () => {
      const output = await run(column, (kit) => raw(kit, CANARY), CANARY, true, true);
      show(`${column.name}: raw, pinned`, output.runtime);
      expect(output.runtime).toContain(CANARY);
    });
  } else {
    // TEST-BUGSNAG-MATRIX-RAW
    it('a raw secret under a denied key or in a URL is censored', async () => {
      const output = await run(column, (kit) => raw(kit, CANARY), CANARY, true, true);
      const where = `${column.name}: raw`;
      show(where, output.runtime);
      expectClean(output.all, where);
      if (column.notCaptured === undefined) {
        expectRendered(output.runtime, CENSORS, where);
      }
    });
  }
});

/**
 * What the SDK sends and prints for an exception nobody caught, in a process
 * that dies of it under the default `onUncaughtException`. Built packages only,
 * since the child loads them by path; the canary reaches the child through its
 * environment, never its source.
 */
const packageJson = resolve(__dirname, '../../package.json');
const bugsnagDist = resolve(__dirname, '../../dist/index.js');
const built = existsSync(bugsnagDist);

describe.skipIf(!built && process.env['CI'] === undefined)(
  'the bugsnag leak matrix: an uncaught exception, sent and printed',
  () => {
    const prelude = [
      "const { createRequire } = require('node:module');",
      `const req = createRequire(${JSON.stringify(packageJson)});`,
      "const Bugsnag = req('@bugsnag/js');",
      "const core = req('@platform-sec/sensitive-string-core');",
      "const lite = createRequire(req.resolve('@platform-sec/sensitive-string-core'))('@platform-sec/sensitive-string-lite');",
      `const { withSensitiveScrubbing } = require(${JSON.stringify(bugsnagDist)});`,
      'const secret = process.env.MATRIX_CANARY;',
      "const ctx = { name: 'matrix', reason: 'building a shape' };",
      "const ApiKey = lite.createSensitive({ policies: { credential: { name: 'credential', redact: () => '[api-key]', requireConstantTimeEquals: true } } });",
      'const values = {',
      "  SensitiveString: () => new core.SensitiveString(secret, 'credential', 'api_key'),",
      "  sealed: () => new core.SensitiveString(secret, 'credential', 'api_key', { sealed: true }),",
      "  derived: () => new core.SensitiveString(secret + '-suffix', 'credential', 'api_key').substring(0, secret.length, ctx),",
      "  'createSensitive() class': () => new ApiKey(secret, 'credential', 'api_key'),",
      "  cleared: () => { const v = new core.SensitiveString(secret, 'credential', 'api_key'); v.clear(ctx); return v; },",
      "  raw: () => ({ authorization: 'Bearer ' + secret }),",
      '  control: () => secret,',
      '};',
      `const base = { apiKey: '${API_KEY}', endpoints: JSON.parse(process.env.MATRIX_ENDPOINTS), autoTrackSessions: false, releaseStage: 'production' };`,
      "Bugsnag.start(process.argv[2] === 'scrubbed' ? withSensitiveScrubbing(base) : base);",
      'const value = values[process.argv[1]]();',
      "process.stdout.write('BUILT\\n');",
    ].join('\n');

    async function uncaught(body: string, which: string, scrubbed: boolean): Promise<Captured> {
      const endpoint = await startEndpoint();
      try {
        const printed = await new Promise<string>((done) => {
          execFile(
            process.execPath,
            [
              '-e',
              `${prelude}\nsetImmediate(() => { ${body} });`,
              which,
              scrubbed ? 'scrubbed' : 'bare',
            ],
            {
              env: {
                ...process.env,
                MATRIX_CANARY: CANARY,
                MATRIX_ENDPOINTS: JSON.stringify(endpoint.endpoints),
              },
              timeout: 8_000,
            },
            (_error, stdout, stderr) => {
              done(`${stdout}${stderr}`);
            }
          );
        });
        expect(printed, `${which}: the child never built its value`).toContain('BUILT');
        expect(endpoint.capture.bodies.length, `${which}: nothing was delivered`).toBeGreaterThan(
          0
        );
        const bodies = endpoint.capture.bodies.map((entry) => entry.body);
        return {
          all: [...bodies, printed].join('\n'),
          runtime: [...bodies.map(withoutSource), printed].join('\n'),
          delivered: bodies.length,
        };
      } finally {
        await endpoint.close();
      }
    }

    // TEST-BUGSNAG-MATRIX-UNCAUGHT-CONTROL
    it('control: a raw canary thrown with no integration arrives', async () => {
      const output = await uncaught('throw value;', 'control', false);
      show('uncaught: control', output.runtime);
      expect(output.runtime).toContain(CANARY);
    });

    for (const [shape, , marker] of SHAPES) {
      // TEST-BUGSNAG-MATRIX-UNCAUGHT
      it(`a ${shape} thrown, and an Error carrying it, stays out and is rendered`, async () => {
        const outputs = await Promise.all([
          uncaught('throw value;', shape, true),
          uncaught('throw new Error(`failed for ${value}`, { cause: value });', shape, true),
        ]);
        outputs.forEach((output, index) => {
          const where = `uncaught: ${shape} [${String(index)}]`;
          show(where, output.runtime);
          expectClean(output.all, where);
          expectRendered(output.runtime, [marker], where);
        });
      });
    }

    // TEST-BUGSNAG-MATRIX-UNCAUGHT-RAW
    it(
      'a raw secret thrown under a denied key is censored in what is sent, and printed ' +
        '(pinned: the default onUncaughtException logs util.inspect of a non-Error)',
      async () => {
        const output = await uncaught('throw value;', 'raw', true);
        show('uncaught: raw', output.runtime);
        const [sent, printed] = splitPrinted(output.runtime);
        expectClean(sent, 'uncaught: raw, sent');
        expectRendered(sent, CENSORS, 'uncaught: raw, sent');
        expect(printed).toContain(CANARY);
      }
    );
  }
);

/** Separate the delivered bodies from what the child printed, at the BUILT line. */
function splitPrinted(output: string): [string, string] {
  const at = output.indexOf('BUILT');
  return [output.slice(0, at), output.slice(at)];
}
