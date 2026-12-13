import { execFile, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync, inflateSync } from 'node:zlib';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { packageRoot } from './fixtures.js';

/**
 * The leak matrix for `newrelic`, after the pattern of core's
 * `third-party-leaks.test.ts`: every shape of value through every position the
 * agent captures, with the integration installed as the README says, and the
 * same position handed the raw canary with no integration as the control that
 * proves the position captures at all.
 *
 * Installed as the README says means the generated `attributes.exclude`
 * spread over a configuration with `allow_all_headers: true`, and
 * `sensitiveAttributes` around every attribute bag the application records. An
 * attribute the application interpolates (`addCustomAttribute(key, `${v}`)`)
 * is recorded as written, since that is what the README's papercut paragraph
 * expects an application to do once it finds the wrapped value dropped.
 *
 * The agent is real and connected, in its own process per row
 * (`leak-driver.cjs`), and posts to a collector this file runs on 127.0.0.1
 * over HTTPS, so the connect payload with the reported configuration, every
 * harvest section and the agent's own log are all captured. The driver marks
 * each column in the collector and in the log, and forces a harvest after it,
 * so each cell's capture is the bytes sent and logged for that column alone.
 *
 * Rows: a `SensitiveString`, a sealed one, a derived one, a value of a
 * `createSensitive()` class, a cleared one, and the raw canary under a name the
 * shared denylist holds (`password`, `authorization`, `token`, `set-cookie`).
 * The value rows use names nothing denies, so what keeps their value out is its
 * own redaction rather than an exclusion that would drop it unseen.
 *
 * Every cell asserts the canary, and its hex and base64 forms, are absent from
 * what was sent and logged, and that the column's witness (a harmless string
 * recorded beside the value) was sent, so a column that captured nothing fails
 * rather than passing. Where the agent records the value at all, the cell also
 * asserts the redaction marker was sent.
 *
 * The agent logs at `debug`, which holds everything `info`, its default, does.
 * At `trace` it does not stay clean, which the last describe pins.
 *
 * Measured against `newrelic` 14.11.0 on Node 22.
 */

const CANARY = 'LEAKED_SECRET_nr_matrix_K7v2';

/** The plaintext and its encodings, as core's matrix searches them. */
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

const FACADE_MARKER = '[REDACTED:credential]';

/**
 * How a column behaves, measured.
 *
 * - `renders`: a value row's marker reaches the payload. False where the agent
 *   drops a non-string value without recording anything in its place.
 * - `raw`: what the raw canary under a denied name does with the integration
 *   installed. `'n/a'` where the position has no name to deny, `'leaks'` where
 *   the agent applies no attribute rule to it (each one is in the README's
 *   "What it cannot reach").
 * - `control`: whether the raw canary with no integration reaches the payload.
 * - `values`: false for a column only the raw row runs.
 */
interface Column {
  readonly renders: boolean;
  readonly raw: 'clean' | 'leaks' | 'n/a';
  readonly control: 'captures' | 'not captured';
  readonly values?: false;
}

const COLUMNS: Record<string, Column> = {
  'error message': { renders: true, raw: 'n/a', control: 'captures' },
  // The value is the error. The agent reads `message` off an object and a
  // wrapped value has none, so the error arrives with an empty message.
  'noticeError(value)': { renders: false, raw: 'n/a', control: 'captures' },
  // The agent reads no own property of an error, so neither does anything.
  'error property': { renders: false, raw: 'clean', control: 'not captured' },
  // `error.cause` is recorded as `[{ message }]`, and an object with no
  // `message` as a fixed placeholder.
  'error cause': { renders: false, raw: 'clean', control: 'captures' },
  'error cause chain': { renders: true, raw: 'n/a', control: 'captures' },
  'noticeError attributes': { renders: true, raw: 'clean', control: 'captures' },
  addCustomAttribute: { renders: true, raw: 'clean', control: 'captures' },
  addCustomAttributes: { renders: true, raw: 'clean', control: 'captures' },
  addCustomSpanAttribute: { renders: true, raw: 'clean', control: 'captures' },
  // Custom events get no attribute rules: a denied name is sent.
  recordCustomEvent: { renders: true, raw: 'leaks', control: 'captures' },
  'recordCustomEvent through sensitiveAttributes': {
    renders: true,
    raw: 'clean',
    control: 'captures',
    values: false,
  },
  // Log events get no attribute rules either, and the README says so.
  recordLogEvent: { renders: true, raw: 'leaks', control: 'captures' },
  'pino forwarding': { renders: true, raw: 'leaks', control: 'captures' },
  // `enduser.id` takes a string, and a wrapped value is dropped.
  setUserID: { renders: false, raw: 'n/a', control: 'captures' },
  // A client span records the outbound query string as `request.parameters.*`
  // with no include, which the generated exact rule is what removes.
  'outbound http': { renders: true, raw: 'clean', control: 'captures' },
  'request headers': { renders: true, raw: 'clean', control: 'captures' },
  'query parameters': { renders: true, raw: 'clean', control: 'captures' },
  // Labels are sent in the connect payload, twice, and are not attributes. A
  // label whose value is not a string is dropped.
  'config: labels': { renders: false, raw: 'leaks', control: 'captures' },
};

const COLUMN_NAMES = Object.keys(COLUMNS);

/** A witness per column, none a prefix of another. */
const WITNESSES: Record<string, string> = Object.fromEntries(
  COLUMN_NAMES.map((name, index) => [name, `WITNESS_nr_c${String(index).padStart(2, '0')}`])
);

const VALUE_ROWS: [string, string][] = [
  ['SensitiveString', FACADE_MARKER],
  ['sealed', FACADE_MARKER],
  ['derived', FACADE_MARKER],
  ['createSensitive() class', '[api-key]'],
  ['cleared', FACADE_MARKER],
];

/** What one row sent and logged, per column, plus what fell outside any. */
interface Capture {
  /** Every body the agent posted while a column was marked, decoded. */
  readonly sent: Map<string, string>;
  /** The agent's log, split at the driver's column marks. */
  readonly logged: Map<string, string>;
  /** The driver's own stdout and stderr. */
  readonly output: string;
}

const STARTUP = '(startup)';

const DRIVER = join(packageRoot(), 'src', '__tests__', 'leak-driver.cjs');
const hasOpenssl = (() => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

let scratch = '';
let key = '';
let cert = '';
const captures = new Map<string, Capture>();

/** One serialized transaction trace inside a payload, as the agent compresses it. */
const COMPRESSED = /"(eJ[A-Za-z0-9+/=]{16,})"/g;

function decode(body: Buffer, encoding: string | undefined): string {
  const plain =
    encoding === 'gzip' ? gunzipSync(body) : encoding === 'deflate' ? inflateSync(body) : body;
  const text = plain.toString('utf8');

  // A transaction trace is a deflated, base64 JSON string inside the JSON. It
  // carries the trace's attributes, so it is searched decoded as well.
  return text.replace(COMPRESSED, (whole, blob: string) => {
    try {
      return `${whole}${inflateSync(Buffer.from(blob, 'base64')).toString('utf8')}`;
    } catch {
      return whole;
    }
  });
}

function append(map: Map<string, string>, column: string, text: string): void {
  map.set(column, `${map.get(column) ?? ''}${text}\n`);
}

/** Run one row against its own collector and split what it captured by column. */
async function runRow(
  row: string,
  integration: boolean,
  columns: readonly string[],
  { level = 'debug', stock = false }: { level?: string; stock?: boolean } = {}
): Promise<Capture> {
  const home = mkdtempSync(join(scratch, 'row-'));
  const sent = new Map<string, string>();
  let current = STARTUP;
  let server: Server | undefined;

  try {
    server = createServer({ key, cert }, (request, response) => {
      const chunks: Buffer[] = [];
      request.on('data', (chunk: Buffer) => chunks.push(chunk));
      request.on('end', () => {
        const url = new URL(request.url ?? '/', 'https://127.0.0.1');

        if (url.pathname === '/mark') {
          current = url.searchParams.get('column') ?? '(unnamed)';
          response.end();
          return;
        }

        const method = url.searchParams.get('method') ?? '';
        const body = decode(Buffer.concat(chunks), request.headers['content-encoding']);
        append(sent, current, `${request.url ?? ''}\n${body}`);

        const port = (server?.address() as { port: number }).port;
        const returned =
          method === 'preconnect'
            ? { redirect_host: `127.0.0.1:${String(port)}` }
            : method === 'connect'
              ? { agent_run_id: 'leak-run' }
              : null;
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify({ return_value: returned }));
      });
    });

    // The agent reuses one keep-alive socket. Closed by the server's default
    // five-second timeout while a slow row was between harvests, the next post
    // failed, the agent kept the data for a later harvest, and the column's
    // bytes arrived under the next column's mark.
    server.keepAliveTimeout = 0;
    await new Promise<void>((done) => server?.listen(0, '127.0.0.1', done));
    writeFileSync(join(home, 'newrelic.js'), 'exports.config = global.__leakMatrixConfig;\n');

    const spec = {
      home,
      collectorPort: (server.address() as { port: number }).port,
      ca: cert,
      row,
      integration,
      canary: CANARY,
      level,
      stock,
      columns: Object.fromEntries(columns.map((column) => [column, WITNESSES[column]])),
    };

    const output = await new Promise<string>((done) => {
      execFile(
        process.execPath,
        [DRIVER],
        {
          cwd: home,
          env: { ...process.env, LEAK_MATRIX_SPEC: JSON.stringify(spec) },
          timeout: 120_000,
          maxBuffer: 64 * 1024 * 1024,
        },
        (error, stdout, stderr) => {
          done(`${error === null ? '' : `${error.message}\n`}${stdout}${stderr}`);
        }
      );
    });

    const logged = new Map<string, string>();
    const logFile = join(home, 'newrelic_agent.log');
    let section = STARTUP;

    if (existsSync(logFile)) {
      for (const line of readFileSync(logFile, 'utf8').split('\n')) {
        const marked = /LEAK_MATRIX_COLUMN ([^"]+)"/.exec(line);
        if (marked?.[1] !== undefined) {
          section = marked[1];
        }
        append(logged, section, line);
      }
    }

    return { sent, logged, output };
  } finally {
    await new Promise<void>((done) => {
      if (server === undefined) {
        done();
        return;
      }
      server.close(() => done());
      server.closeAllConnections();
    });
    rmSync(home, { recursive: true, force: true });
  }
}

function expectClean(output: string, where: string): void {
  for (const form of FORMS) {
    expect(output, where).not.toContain(form);
  }
}

/** Where a string was sent instead, for a failure message. */
function sectionsWith(capture: Capture, text: string): string {
  const found = [...capture.sent].filter(([, sent]) => sent.includes(text)).map(([name]) => name);
  return found.length === 0 ? 'sent in no section' : `sent under ${found.join(', ')}`;
}

function captureOf(row: string): Capture {
  const capture = captures.get(row);
  expect(capture, `${row} produced no capture`).toBeDefined();
  expect(capture?.output, `${row}: the driver did not finish`).toContain('ROW DONE');
  return capture as Capture;
}

/**
 * What one cell logged. The section has to exist: the driver waits for its
 * end mark to reach the file, and a log cut short would otherwise read as one
 * with nothing in it.
 */
function loggedFor(capture: Capture, column: string): string {
  const logged = capture.logged.get(column);
  expect(logged, `${column}: the agent log has no section for it`).toBeDefined();
  return logged ?? '';
}

/** The column captured something, or the cell fails rather than passing on nothing. */
function expectSent(capture: Capture, column: string): void {
  const proof = proofOf(column);
  expect(
    sentFor(capture, column),
    `${column}: nothing was sent (${sectionsWith(capture, proof)})`
  ).toContain(proof);
}

/**
 * What shows that a column captured anything: its witness, and for the
 * outbound call the client span's own URL, since the inbound transaction
 * carries the witness either way.
 */
function proofOf(column: string): string {
  const witness = WITNESSES[column] ?? '';
  return column === 'outbound http' ? `/out/${witness}` : witness;
}

/** What one cell sent, which for the labels column is the connect payload. */
function sentFor(capture: Capture, column: string): string {
  const startup = column === 'config: labels' ? (capture.sent.get(STARTUP) ?? '') : '';
  return (capture.sent.get(column) ?? '') + startup;
}

const RAW_COLUMNS = COLUMN_NAMES.filter((name) => COLUMNS[name]?.raw !== 'n/a');
const VALUE_COLUMNS = COLUMN_NAMES.filter((name) => COLUMNS[name]?.values !== false);

describe.skipIf(!hasOpenssl && process.env['CI'] === undefined)(
  'the leak matrix, for newrelic',
  () => {
    beforeAll(async () => {
      expect(hasOpenssl, 'CI is set and openssl is missing').toBe(true);
      scratch = mkdtempSync(join(tmpdir(), 'sensitive-newrelic-leaks-'));
      execFileSync(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'ec',
          '-pkeyopt',
          'ec_paramgen_curve:prime256v1',
          '-nodes',
          '-keyout',
          join(scratch, 'key.pem'),
          '-out',
          join(scratch, 'cert.pem'),
          '-days',
          '1',
          '-subj',
          '/CN=127.0.0.1',
          '-addext',
          'subjectAltName=IP:127.0.0.1',
        ],
        { stdio: 'ignore' }
      );
      key = readFileSync(join(scratch, 'key.pem'), 'utf8');
      cert = readFileSync(join(scratch, 'cert.pem'), 'utf8');

      const runs: [string, Promise<Capture>][] = [
        ['control', runRow('control', false, COLUMN_NAMES)],
        ['raw', runRow('raw', true, RAW_COLUMNS)],
        ['raw at trace', runRow('raw', true, ['query parameters'], { level: 'trace' })],
        ['control at stock', runRow('control', false, ['outbound http'], { stock: true })],
        ...VALUE_ROWS.map(
          ([row]) => [row, runRow(row, true, VALUE_COLUMNS)] as [string, Promise<Capture>]
        ),
      ];

      for (const [row, run] of runs) {
        captures.set(row, await run);
      }
    }, 300_000);

    afterAll(() => {
      if (scratch !== '') {
        rmSync(scratch, { recursive: true, force: true });
      }
    });

    describe('the control: the raw canary with no integration', () => {
      for (const column of COLUMN_NAMES) {
        const expected = COLUMNS[column]?.control;

        it(`${column}: ${expected === 'captures' ? 'reaches the payload' : 'is not captured'}`, () => {
          const capture = captureOf('control');
          const sent = sentFor(capture, column);

          expectSent(capture, column);
          if (expected === 'captures') {
            expect(sent, column).toContain(CANARY);
          } else {
            expectClean(sent, column);
          }
        });
      }

      it('outbound http: reaches a client span with no include for query parameters', () => {
        // The inbound query string sits at destination NONE until an include
        // lifts it. An outbound call's does not: its client span carries it as
        // `request.parameters.<name>` at stock settings, so the generated exact
        // rule for that name is doing work rather than standing by.
        const capture = captureOf('control at stock');
        expectSent(capture, 'outbound http');
        expect(sentFor(capture, 'outbound http')).toContain(`request.parameters.ref":"${CANARY}`);
      });

      it('reaches the agent log at debug', () => {
        const capture = captureOf('control');
        expect([...capture.logged.values()].join('\n')).toContain(CANARY);
      });
    });

    describe.each(VALUE_ROWS)('a %s', (row, marker) => {
      for (const column of VALUE_COLUMNS) {
        it(column, () => {
          const capture = captureOf(row);
          const sent = sentFor(capture, column);
          const where = `${row}: ${column}`;

          expectSent(capture, column);
          expectClean(sent, `${where} (sent)`);
          expectClean(loggedFor(capture, column), `${where} (logged)`);

          if (COLUMNS[column]?.renders === true) {
            expect(sent, `${where}: the payload never mentions the value`).toContain(marker);
          }
        });
      }

      it('sends and logs nothing outside a column', () => {
        const capture = captureOf(row);
        expectClean(capture.sent.get(STARTUP) ?? '', `${row}: startup`);
        expectClean(capture.sent.get('shutdown') ?? '', `${row}: shutdown`);
        expectClean([...capture.logged.values()].join('\n'), `${row}: the whole log`);
        expectClean(capture.output, `${row}: the driver's output`);
      });
    });

    describe('the raw canary under a denied name', () => {
      for (const column of RAW_COLUMNS) {
        const expected = COLUMNS[column]?.raw;

        it(`${column}: ${expected === 'clean' ? 'is excluded' : 'reaches the payload, out of reach of attribute rules'}`, () => {
          const capture = captureOf('raw');
          const sent = sentFor(capture, column);

          expectSent(capture, column);
          expectClean(loggedFor(capture, column), `raw: ${column} (logged)`);

          if (expected === 'clean') {
            expectClean(sent, `raw: ${column}`);
          } else {
            expect(sent, column).toContain(CANARY);
          }
        });
      }
    });

    describe('the agent log at trace, for the raw canary', () => {
      it('sends nothing, and logs the request URL with its query string', () => {
        const capture = captureOf('raw at trace');
        const sent = sentFor(capture, 'query parameters');

        expectSent(capture, 'query parameters');
        expectClean(sent, 'raw at trace: sent');
        // The tracer logs every segment name, which for the inbound request is
        // the URL as received. No attribute rule reaches a log line.
        expect(loggedFor(capture, 'query parameters')).toContain(`token=${CANARY}`);
      });
    });
  }
);
