/**
 * The leak matrix for this package: each shape of value through each capture
 * path `rollbar` 3.1.0 has on Node, with the package installed as the README
 * says, and what the SDK would have sent or printed searched for the value.
 *
 * Rows are shapes of value: a `SensitiveString`, a sealed one, a derived one, a
 * value of a `createSensitive()` class, a cleared one, and a raw canary under a
 * key Rollbar's list and this package's both name (`authorization`, `password`).
 * A raw canary is placed only where a key could catch it; a raw string inside a
 * message is no key's business, and the README says so.
 *
 * Columns are capture paths: an error's message, its properties, its cause,
 * custom data and extra arguments, a value as the custom argument itself,
 * `captureEvent()`, console and network telemetry, the `payload` option at
 * construction and through `configure()`, person context, request context, the
 * notifier's own logging, what a process reports for an exception nobody
 * caught, and the stack locals Rollbar reads for one.
 *
 * Every cell asserts the canary, and its hex and base64 forms, are absent from
 * everything captured, that a wrapped row's label is too, and that the capture
 * mentions the value (its marker, or a censor in its key's place), so a cell
 * whose capture came back empty fails. Each column is run once more with a raw
 * string in the same position and nothing installed, and that control must
 * show the canary: a column that captures nothing cannot pass for having
 * leaked nothing. Where a raw row leaks for a reason outside this package, the
 * cell is pinned with `it.fails` and the column says why.
 *
 * `LEAK_MATRIX_PRINT=1` prints what each cell captured.
 */

import { execFile } from 'node:child_process';
import { Console } from 'node:console';
import { existsSync } from 'node:fs';
import { createServer, request as httpRequest, type Server } from 'node:http';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import * as util from 'node:util';

import { SensitiveString } from '@platform-sec/sensitive-string-core';
import Rollbar from 'rollbar';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { withSensitiveScrubbing, type RollbarConfig } from '../install.js';
import { startEndpoint, type Endpoint } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_rollbar_matrix_Q8n4';
const PRINT = process.env['LEAK_MATRIX_PRINT'] === '1';

/** The plaintext and its encodings, at every base64 alignment, as core's matrix searches. */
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

const CTX = { name: 'rollbar-leak-matrix', reason: 'building a shape' };
/**
 * The label every wrapped row carries. Not a name on any deny list: Rollbar
 * echoes its config, `scrubFields` included, into every occurrence, so a label
 * such as `api_key` would be found in every capture whether the value was
 * rendered or not. Labels are off by default, so it must not be found at all.
 */
const LABEL = 'matrix_label_v7';
const FACADE_MARKER = '[REDACTED:credential]';

/**
 * Lite as core's built output loads it. This package resolves core to its
 * `dist`, which loads lite's `dist` by name, so a class made from lite's source
 * would be a second copy and refused at load.
 */
const fromCore = createRequire(require.resolve('@platform-sec/sensitive-string-core'));
const { createSensitive } = fromCore(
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

/**
 * Where a cell puts its value. A wrapped value goes under a key no list names,
 * so only the value's own redaction can keep it out; a raw canary goes under
 * the key its row names, so only a key list can.
 */
interface Placement {
  /** The value itself, for an interpolation or an argument. A raw row puts nothing secret here. */
  readonly value: unknown;
  /** A record holding the value under its key. */
  readonly keyed: () => Record<string, unknown>;
  /** A query string holding the value. */
  readonly query: string;
}

interface Row {
  readonly name: string;
  readonly placement: () => Placement;
  /** What the capture must mention for the cell to count as having captured anything. */
  readonly mentions: readonly string[];
  /** A raw row: its canary has a key and nothing else to protect it. */
  readonly raw: boolean;
}

function wrapped(make: () => unknown): () => Placement {
  return () => {
    const value = make();
    return {
      value,
      keyed: () => ({ value }),
      query: `value=${encodeURIComponent(String(value))}&page=2`,
    };
  };
}

function rawUnder(key: string): () => Placement {
  return () => ({
    // The canary is under its key and nowhere else: a raw string in a message
    // or a bare argument is no key list's to catch.
    value: 'plain-value',
    keyed: () => ({ [key]: CANARY, note: 'keep-me' }),
    query: `${key}=${CANARY}&page=2`,
  });
}

/** The control's placement: a raw canary where a wrapped row puts its value. */
const CONTROL: () => Placement = () => ({
  value: CANARY,
  keyed: () => ({ value: CANARY }),
  query: `value=${CANARY}&page=2`,
});

/**
 * A censor written in the key's place: Rollbar's own or the shared layer's, in
 * a JSON body or a query string. A censor alone would prove nothing, since some
 * other key in the payload may have been censored.
 */
function censoredUnder(key: string): string[] {
  return ['********', '[SCRUBBED]'].flatMap((censor) => [
    `"${key}":"${censor}"`,
    `${key}=${censor}`,
    `${key}=${encodeURIComponent(censor)}`,
  ]);
}

const ROWS: readonly Row[] = [
  {
    name: 'SensitiveString',
    placement: wrapped(() => new SensitiveString(CANARY, 'credential', LABEL)),
    mentions: [FACADE_MARKER],
    raw: false,
  },
  {
    name: 'sealed',
    placement: wrapped(() => new SensitiveString(CANARY, 'credential', LABEL, { sealed: true })),
    mentions: [FACADE_MARKER],
    raw: false,
  },
  {
    name: 'derived',
    placement: wrapped(() =>
      new SensitiveString(`${CANARY}-suffix`, 'credential', LABEL).substring(0, CANARY.length, CTX)
    ),
    mentions: [FACADE_MARKER],
    raw: false,
  },
  {
    // Rollbar flattens a value to its own enumerable properties before the
    // seam, and the package puts back the facade's marker for the class it
    // names, so a structured position renders `[REDACTED:credential]` rather
    // than this class's own redaction. An interpolation renders its own.
    name: 'createSensitive() class',
    placement: wrapped(() => new ApiKey(CANARY, 'credential', LABEL)),
    mentions: ['[api-key]', FACADE_MARKER],
    raw: false,
  },
  {
    name: 'cleared',
    placement: wrapped(() => {
      const value = new SensitiveString(CANARY, 'credential', LABEL);
      value.clear(CTX);
      return value;
    }),
    mentions: [FACADE_MARKER],
    raw: false,
  },
  {
    name: 'raw under authorization',
    placement: rawUnder('authorization'),
    mentions: censoredUnder('authorization'),
    raw: true,
  },
  {
    name: 'raw under password',
    placement: rawUnder('password'),
    mentions: censoredUnder('password'),
    raw: true,
  },
];

function expectClean(output: string, where: string): void {
  for (const form of FORMS) {
    expect(output, where).not.toContain(form);
  }
}

function expectRendered(output: string, mentions: readonly string[], where: string): void {
  const found = mentions.some(
    (mention) => output.includes(mention) || output.includes(encodeURIComponent(mention))
  );
  expect(found, `${where}: the capture never mentions the value`).toBe(true);
}

/** Labels are off by default, and a wrapped row's label is in no other string. */
function expectNoLabel(output: string, row: Row, where: string): void {
  if (!row.raw) {
    expect(output, `${where}: the label left the process`).not.toContain(LABEL);
  }
}

function leaked(output: string): boolean {
  return FORMS.some((form) => output.includes(form));
}

/** What one cell captured, each part searched on its own. */
type Captured = string[];

interface Harness {
  readonly endpoint: Endpoint;
  /** Lines the notifier and the process printed while the cell ran. */
  readonly printed: string[];
}

let harness: Harness;
let clients: Rollbar[] = [];
let servers: Server[] = [];

beforeEach(async () => {
  const printed: string[] = [];
  for (const level of ['error', 'warn', 'info', 'log', 'debug'] as const) {
    vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
      printed.push(util.format(...args));
    });
  }
  harness = { endpoint: await startEndpoint(), printed };
});

afterEach(async () => {
  for (const client of clients) {
    // Every client patches `http.request`, `fetch` and the standard streams
    // when telemetry is on; restore them so no cell inherits another's.
    const instrumenter = (client as unknown as { instrumenter: Instrumenter }).instrumenter;
    instrumenter.deinstrumentNetwork();
    instrumenter.deinstrumentConsole();
  }
  clients = [];
  await Promise.all(
    servers.map((server) => new Promise<void>((done) => server.close(() => done())))
  );
  servers = [];
  await harness.endpoint.close();
  vi.restoreAllMocks();
});

interface Instrumenter {
  deinstrumentNetwork(): void;
  deinstrumentConsole(): void;
}

/** A client as the README installs it, or bare for a control. */
function client(install: boolean, config: RollbarConfig = {}): Rollbar {
  const base: RollbarConfig = {
    accessToken: '0'.repeat(32),
    endpoint: harness.endpoint.url,
    captureUncaught: false,
    captureUnhandledRejections: false,
    // The rate limit is process-global across clients, at 60 a minute, and the
    // matrix sends more than that. A dropped item would read as a clean cell.
    itemsPerMinute: 1_000_000,
    ...config,
  };
  const made = new Rollbar(install ? withSensitiveScrubbing(base) : base);
  clients.push(made);
  return made;
}

/** A client method called with the arguments the runtime takes, bound to the client. */
function loosely(
  target: Rollbar,
  name: 'captureEvent' | 'configure'
): (...args: unknown[]) => unknown {
  return (target[name] as (...args: unknown[]) => unknown).bind(target);
}

/** Report through one of the level methods and wait for the delivery. */
async function send(target: Rollbar, ...args: unknown[]): Promise<void> {
  await new Promise<void>((done) => {
    (target.error as (...a: unknown[]) => void)(...args, () => done());
  });
}

function captured(): Captured {
  return [harness.endpoint.capture.raw(), harness.printed.join('\n')];
}

/** A server the network column calls, echoing request headers as response headers. */
async function echoServer(): Promise<string> {
  const server = createServer((request, response) => {
    const echoed: Record<string, string> = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (typeof value === 'string' && !['host', 'connection', 'content-length'].includes(name)) {
        echoed[name] = value;
      }
    }
    response.writeHead(200, echoed);
    response.end('ok');
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  servers.push(server);
  return `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
}

function headersOf(record: Record<string, unknown>): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(record)) {
    headers[name === 'value' ? 'x-value' : name] = String(value);
  }
  return headers;
}

/** A request as an express handler holds one. */
function requestFrom(p: Placement): Record<string, unknown> {
  const keyed = p.keyed();
  return {
    url: `/pay/42?${p.query}`,
    method: 'POST',
    headers: {
      host: '127.0.0.1:8080',
      'x-trace': 'keep-me',
      ...Object.fromEntries(
        Object.entries(keyed).map(([name, value]) => [name === 'value' ? 'x-value' : name, value])
      ),
    },
    body: { ...keyed, amount: 10 },
    socket: { remoteAddress: '1.2.3.4' },
  };
}

interface Column {
  /** Whether a raw row has a key to stand under in this column. */
  readonly keyed: boolean;
  /**
   * Why a raw row leaks here with the package installed, when it does and the
   * leak is outside anything the package can reach. Those cells are pinned
   * with `it.fails`, so a change that closes one is noticed.
   */
  readonly rawLeaks?: string;
  /**
   * Why the label is in this column's capture. Set where the capture is text
   * `util.inspect` wrote, which renders a value as `SensitiveString<class:label>`
   * by core's design, before Rollbar or this package sees it.
   */
  readonly labelInText?: string;
  /** What else counts as the capture mentioning the value, in this column alone. */
  readonly mentions?: readonly string[];
  run(p: Placement, install: boolean): Promise<Captured>;
}

const COLUMNS: Record<string, Column> = {
  'error message, interpolated, and the next occurrence carrying it as telemetry': {
    keyed: false,
    async run(p, install) {
      const target = client(install);
      await send(target, new Error(`request failed for ${String(p.value)}`));
      await send(target, `login failed for ${String(p.value)}`);
      await send(target, new Error('second'));
      return captured();
    },
  },
  'error properties, through addErrorContext and rollbarContext': {
    keyed: true,
    async run(p, install) {
      const target = client(install, { addErrorContext: true });
      await send(
        target,
        Object.assign(new Error('boom'), { token: p.value, rollbarContext: p.keyed() })
      );
      return captured();
    },
  },
  'error cause: an Error, a cause carrying context, and a bare value': {
    keyed: true,
    async run(p, install) {
      const target = client(install, { addErrorContext: true });
      const inner = Object.assign(new Error(`inner ${String(p.value)}`), {
        rollbarContext: p.keyed(),
      });
      await send(target, new Error('outer', { cause: inner }));
      await send(target, new Error('outer', { cause: p.value }));
      return captured();
    },
  },
  'custom data and extra arguments': {
    keyed: true,
    async run(p, install) {
      const target = client(install);
      await send(target, new Error('boom'), p.keyed(), [p.keyed()], p.value);
      await send(target, new Error('boom'), { nested: { deep: p.keyed() } });
      return captured();
    },
  },
  'a value passed as the custom argument itself': {
    keyed: false,
    // The custom data is the value itself, so after the restore it is a marker
    // where an object belongs, and the package's report takes its place. The
    // report naming the class is what is left to show the value was seen.
    mentions: ['"classes":"credential"'],
    async run(p, install) {
      const target = client(install);
      await send(target, new Error('boom'), p.value);
      return captured();
    },
  },
  'captureEvent telemetry': {
    keyed: true,
    async run(p, install) {
      const target = client(install);
      target.captureEvent(p.keyed(), 'info');
      // The type, metadata and level form, which the runtime takes and the
      // published declaration does not.
      loosely(target, 'captureEvent')('manual', { nested: p.keyed() }, 'error');
      await send(target, new Error('boom'));
      return captured();
    },
  },
  'console telemetry': {
    keyed: true,
    // Rollbar records a line as the text the stream was handed, so a record
    // logged with a raw value under `password` reaches the transform as one
    // string. No key survives the formatting, and the README lists a value an
    // application logged as not covered.
    rawLeaks: 'a logged line is text by the time Rollbar records it',
    labelInText: 'the line is what util.inspect wrote',
    async run(p, install) {
      // Silence the streams before Rollbar wraps them, so the lines reach its
      // telemetry and not the test run's output. `afterEach` takes Rollbar's
      // wrapper off first and then these mocks.
      for (const stream of [process.stdout, process.stderr]) {
        vi.spyOn(stream, 'write').mockImplementation(() => true);
      }
      const target = client(install, { autoInstrument: { log: true, network: false } });
      const out = new Console({ stdout: process.stdout, stderr: process.stderr });
      out.log('login', p.keyed());
      out.error(`failed for ${String(p.value)}`);
      await send(target, new Error('boom'));
      return [harness.endpoint.capture.raw()];
    },
  },
  'network telemetry, http and fetch, request and response headers': {
    keyed: true,
    async run(p, install) {
      const base = await echoServer();
      const target = client(install, {
        autoInstrument: {
          log: false,
          network: true,
          networkRequestHeaders: true,
          networkResponseHeaders: true,
        },
      });
      const headers = headersOf(p.keyed());
      await new Promise<void>((done, fail) => {
        const outgoing = httpRequest(`${base}/a?${p.query}`, { headers }, (response) => {
          response.resume();
          response.on('end', done);
        });
        outgoing.on('error', fail);
        outgoing.end();
      });
      await (await fetch(`${base}/b?${p.query}`, { headers })).text();
      await send(target, new Error('boom'));
      return [harness.endpoint.capture.raw()];
    },
  },
  'payload option at construction': {
    keyed: true,
    async run(p, install) {
      const target = client(install, { payload: { custom: p.keyed(), context: 'pay' } });
      await send(target, new Error('boom'));
      return captured();
    },
  },
  'payload option through configure()': {
    keyed: true,
    async run(p, install) {
      const target = client(install);
      target.configure({ payload: { custom: p.keyed() } });
      // The second argument is payload data, which the runtime merges into
      // `payload` and the published declaration leaves out.
      loosely(target, 'configure')({}, { extra: p.keyed() });
      await send(target, new Error('boom'));
      return captured();
    },
  },
  'person: payload.person, req.rollbar_person, req.user': {
    keyed: true,
    async run(p, install) {
      const target = client(install, {
        payload: { person: { id: 'u1', ...p.keyed() } },
        captureEmail: true,
        captureUsername: true,
      });
      await send(target, new Error('boom'));
      await send(target, new Error('boom'), {
        ...requestFrom(CLEAN),
        rollbar_person: { id: 'u2', ...p.keyed() },
      });
      await send(target, new Error('boom'), {
        ...requestFrom(CLEAN),
        user: { id: p.value, username: p.value, email: p.value },
      });
      return captured();
    },
  },
  'request: headers, query and body': {
    keyed: true,
    async run(p, install) {
      const target = client(install);
      await send(target, new Error('boom'), requestFrom(p));
      const json = requestFrom(p);
      await send(target, new Error('boom'), {
        ...json,
        headers: { ...(json['headers'] as object), 'content-type': 'application/json' },
        body: JSON.stringify(p.keyed()),
      });
      return captured();
    },
  },
  'the notifier own logging, verbose': {
    keyed: true,
    // With `verbose: true` the queue hands the original Error to
    // `console.error`, which prints its own enumerable properties. That is the
    // vendor's logger, outside the payload and every seam; with console
    // telemetry on as well, the printed line reaches the next occurrence as text.
    rawLeaks: "Rollbar's verbose logger prints the original Error, own properties and all",
    labelInText: 'console.error inspects the Error and the value on it',
    async run(p, install) {
      const target = client(install, { verbose: true, logLevel: 'debug' });
      await send(target, Object.assign(new Error(`failed ${String(p.value)}`), p.keyed()));
      return [harness.printed.join('\n')];
    },
  },
};

/** A placement with nothing sensitive in it, for the request a person column needs. */
const CLEAN: Placement = { value: 'plain', keyed: () => ({ value: 'plain' }), query: 'page=2' };

describe('the rollbar leak matrix', () => {
  for (const [column, spec] of Object.entries(COLUMNS)) {
    describe(column, () => {
      it('control: a raw string there, with nothing installed, is captured', async () => {
        const outputs = await spec.run(CONTROL(), false);
        if (PRINT) {
          process.stderr.write(
            `\n[control: ${column}]\n${outputs.join('\n---\n').slice(0, 3000)}\n`
          );
        }
        expect(outputs.some(leaked), `${column}: the control never reached the capture`).toBe(true);
      });

      for (const row of ROWS) {
        if (row.raw && !spec.keyed) {
          continue;
        }
        const cell = row.raw && spec.rawLeaks !== undefined ? it.fails : it;
        cell(row.name, async () => {
          const outputs = await spec.run(row.placement(), true);
          const joined = outputs.join('\n');
          if (PRINT) {
            process.stderr.write(`\n[${row.name}: ${column}]\n${joined.slice(0, 3000)}\n`);
          }
          outputs.forEach((output, index) => {
            expectClean(output, `${row.name}: ${column} [${String(index)}]`);
          });
          if (spec.labelInText === undefined) {
            expectNoLabel(joined, row, `${row.name}: ${column}`);
          }
          expectRendered(
            joined,
            [...row.mentions, ...(spec.mentions ?? [])],
            `${row.name}: ${column}`
          );
        });
      }
    });
  }
});

// What a process reports for an exception nobody caught, and the stack locals
// Rollbar reads for one, in a child that loads the built packages. The canary
// reaches the child through its environment, never its source, which Node
// echoes when a line throws. `Locals` is not in rollbar's `exports` map in
// 3.1.0, so the child imports it by path, which is how an application on this
// version would have to.
const packageJson = resolve(__dirname, '../../package.json');
const packageDist = resolve(__dirname, '../../dist/index.js');
const built = existsSync(packageDist);
/** A child loads three packages and the SDK; on a busy machine that alone took seconds. */
const CHILD_TIMEOUT = 30_000;

const CHILD = `
import { createRequire } from 'node:module';
const req = createRequire(process.env.MATRIX_PACKAGE);
const Rollbar = req('rollbar');
const { default: Locals } = await import(
  req.resolve('rollbar').replace(/dist[\\\\/]rollbar\\.cjs$/, 'src/server/locals.js')
);
const { withSensitiveScrubbing } = req(process.env.MATRIX_DIST);
const core = req('@platform-sec/sensitive-string-core');
const lite = createRequire(req.resolve('@platform-sec/sensitive-string-core'))(
  '@platform-sec/sensitive-string-lite'
);
const secret = process.env.MATRIX_CANARY;
const LABEL = process.env.MATRIX_LABEL;
const [row, mode, install] = process.argv.slice(1);
const ctx = { name: 'child', reason: 'building a shape' };
const ApiKey = lite.createSensitive({
  policies: {
    credential: { name: 'credential', redact: () => '[api-key]', requireConstantTimeEquals: true },
  },
});
const wrapped = {
  'SensitiveString': () => new core.SensitiveString(secret, 'credential', LABEL),
  'sealed': () => new core.SensitiveString(secret, 'credential', LABEL, { sealed: true }),
  'derived': () =>
    new core.SensitiveString(secret + '-suffix', 'credential', LABEL).substring(0, secret.length, ctx),
  'createSensitive() class': () => new ApiKey(secret, 'credential', LABEL),
  'cleared': () => {
    const value = new core.SensitiveString(secret, 'credential', LABEL);
    value.clear(ctx);
    return value;
  },
};
let value;
let record;
if (row === 'control') {
  value = secret;
  record = { value: secret };
} else if (row.startsWith('raw under ')) {
  value = 'plain-value';
  record = { [row.slice('raw under '.length)]: secret, note: 'keep-me' };
} else {
  value = wrapped[row]();
  record = { value };
}
const config = {
  accessToken: '0'.repeat(32),
  endpoint: process.env.MATRIX_ENDPOINT,
  captureUncaught: true,
  captureUnhandledRejections: true,
  addErrorContext: true,
  itemsPerMinute: 1000000,
  ...(mode === 'locals' ? { locals: { module: Locals } } : {}),
};
const rollbar = new Rollbar(install === '1' ? withSensitiveScrubbing(config) : config);
function failing(token, context) {
  const local = { token, context };
  throw Object.assign(new Error('failed for ' + String(token), { cause: new Error('inner ' + String(token)) }), {
    rollbarContext: context,
    local,
  });
}
setTimeout(() => failing(value, record), 20);
if (mode === 'uncaught') {
  setTimeout(() => {
    Promise.reject(Object.assign(new Error('rejected for ' + String(value)), { rollbarContext: record }));
  }, 40);
}
setTimeout(() => rollbar.wait(() => process.exit(0)), 400);
setTimeout(() => process.exit(2), 8000);
`;

async function runChild(row: string, mode: string, install: boolean): Promise<Captured> {
  const endpoint = await startEndpoint();
  try {
    const printed = await new Promise<string>((done) => {
      execFile(
        process.execPath,
        ['--input-type=module', '-e', CHILD, row, mode, install ? '1' : '0'],
        {
          env: {
            ...process.env,
            MATRIX_CANARY: CANARY,
            MATRIX_LABEL: LABEL,
            MATRIX_PACKAGE: packageJson,
            MATRIX_DIST: packageDist,
            MATRIX_ENDPOINT: endpoint.url,
          },
          timeout: 15_000,
        },
        (_error, stdout, stderr) => {
          done(`${stdout}${stderr}`);
        }
      );
    });
    const expected = mode === 'uncaught' ? 2 : 1;
    expect(
      endpoint.capture.bodies.length,
      `${row}, ${mode}: the child delivered ${String(endpoint.capture.bodies.length)} occurrences\n${printed}`
    ).toBe(expected);
    return [endpoint.capture.raw(), printed];
  } finally {
    await endpoint.close();
  }
}

describe.skipIf(!built && process.env['CI'] === undefined)(
  'the rollbar leak matrix, in a process that does not catch',
  () => {
    const CHILD_COLUMNS: Record<string, string> = {
      'an uncaught exception and an unhandled rejection, message, cause and rollbarContext':
        'uncaught',
      'the stack locals Rollbar reads for an uncaught exception': 'locals',
    };

    for (const [column, mode] of Object.entries(CHILD_COLUMNS)) {
      describe(column, () => {
        it(
          'control: a raw string there, with nothing installed, is captured',
          async () => {
            expect(built, 'CI is set and the package has no dist').toBe(true);
            const outputs = await runChild('control', mode, false);
            if (PRINT) {
              process.stderr.write(
                `\n[control: ${column}]\n${outputs.join('\n---\n').slice(0, 3000)}\n`
              );
            }
            expect(outputs.some(leaked), `${column}: the control never reached the capture`).toBe(
              true
            );
          },
          CHILD_TIMEOUT
        );

        for (const row of ROWS) {
          it(
            row.name,
            async () => {
              const outputs = await runChild(row.name, mode, true);
              const joined = outputs.join('\n');
              if (PRINT) {
                process.stderr.write(`\n[${row.name}: ${column}]\n${joined.slice(0, 3000)}\n`);
              }
              outputs.forEach((output, index) => {
                expectClean(output, `${row.name}: ${column} [${String(index)}]`);
              });
              expectNoLabel(joined, row, `${row.name}: ${column}`);
              expectRendered(joined, row.mentions, `${row.name}: ${column}`);
            },
            CHILD_TIMEOUT
          );
        }
      });
    }
  }
);
