import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { join } from 'node:path';

import { beforeAll, describe, expect, it } from 'vitest';

import { ensureBuilt, packageRoot, type EncodedSpan } from './fixtures.js';
import { decodeMsgpack } from './msgpack.js';

/**
 * The leak matrix for `dd-trace`, after the pattern of core's
 * `third-party-leaks.test.ts`: every shape of value, put through every capture
 * path the agent has, with this package installed as its README says.
 *
 * Each row runs in a process of its own (`leak-driver.cjs`) against a local
 * stand-in for the trace agent, which receives everything the agent would
 * send: the msgpack trace payload, telemetry, remote configuration polls and
 * runtime metrics, which go through the same agent URL as `/dogstatsd/v2/proxy`.
 * The agent's own log is the process's stdout and stderr with
 * `DD_TRACE_DEBUG` on, which prints every encoded trace and the startup
 * configuration.
 *
 * Every cell asserts the plaintext, and its hex and base64 forms, never reach
 * what was captured for its column. Where the column captured the value it
 * also asserts the output mentions it, so an empty capture fails. The control
 * row is the raw string with nothing installed: a column whose control holds
 * the canary captures, and a column whose control does not is reported as one
 * the agent never records, rather than passing for having seen nothing.
 *
 * Measured against `dd-trace` 6.24.0 on Node 22.
 */

const CANARY = 'LEAKED_SECRET_dd_leak_matrix_P4w9';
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

const FACADE = ['[REDACTED:credential]', encodeURIComponent('[REDACTED:credential]')];

/** One shape of value per row, by its driver name, and what it renders as. */
const ROWS: [string, readonly string[]][] = [
  ['SensitiveString', FACADE],
  ['sealed', FACADE],
  ['derived', FACADE],
  ['createSensitive() class', ['[api-key]', encodeURIComponent('[api-key]')]],
  ['cleared', FACADE],
  // A raw string under a denied key: `authorization`, `password`, `cookie` in
  // the query. What the scrubber writes over it is the mention.
  ['raw', ['[SCRUBBED]', '<redacted>']],
];

/** The columns that run in a trace of their own, in the driver's names. */
const TRACE_COLUMNS = [
  'error',
  'cause',
  'tags',
  'events',
  'links',
  'headers',
  'query',
  'body',
  'user',
  'baggage',
] as const;

type Column = (typeof TRACE_COLUMNS)[number] | 'tracer log' | 'telemetry and runtime metrics';

const COLUMNS: readonly Column[] = [
  ...TRACE_COLUMNS,
  'tracer log',
  'telemetry and runtime metrics',
];

/**
 * Columns the agent records nothing of the value in, whatever is installed.
 * Each is pinned by its control below, so a release that starts capturing one
 * fails here rather than silently joining the matrix unasserted.
 *
 * - `cause`: the formatter writes `error.message`, `error.type` and
 *   `error.stack`, and a V8 stack does not include the cause.
 * - `body`: no web plugin records a request body; AppSec and IAST, which can,
 *   are off by default.
 * - telemetry and runtime metrics carry configuration and counters, and no
 *   value the application handled.
 */
const NOT_CAPTURED: ReadonlySet<Column> = new Set<Column>([
  'cause',
  'body',
  'telemetry and runtime metrics',
]);

/**
 * Cells that capture nothing for one row only. The raw row keeps its secret
 * out of free text, since key-based scrubbing claims nothing there, so in the
 * error column it sits only on a property, which the agent never records.
 */
const NOT_CAPTURED_FOR: Readonly<Record<string, ReadonlySet<Column>>> = {
  raw: new Set<Column>(['error']),
};

interface Capture {
  spans: EncodedSpan[];
  other: string[];
  log: string;
  traces: Record<string, string>;
  errors: string[];
  reports: { kind: string; failed: boolean }[];
}

function run(row: string, install: boolean): Promise<Capture> {
  const spans: EncodedSpan[] = [];
  const other: string[] = [];

  const agent = createServer((request, response) => {
    const chunks: Buffer[] = [];

    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks);

      if (request.url?.startsWith('/v0.4/traces') === true) {
        const traces = decodeMsgpack(body);

        if (Array.isArray(traces)) {
          for (const trace of traces) {
            if (Array.isArray(trace)) {
              spans.push(...(trace as EncodedSpan[]));
            }
          }
        }
      } else {
        other.push(`${request.method ?? ''} ${request.url ?? ''}\n${body.toString('latin1')}`);
      }

      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ rate_by_service: {} }));
    });
  });

  return new Promise<Capture>((resolve, reject) => {
    agent.listen(0, '127.0.0.1', () => {
      const address = agent.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;

      execFile(
        process.execPath,
        [
          join(packageRoot(), 'src', '__tests__', 'leak-driver.cjs'),
          JSON.stringify({
            row,
            install,
            control: !install,
            agentUrl: `http://127.0.0.1:${String(port)}`,
          }),
        ],
        {
          cwd: packageRoot(),
          encoding: 'utf8',
          timeout: 60_000,
          maxBuffer: 64 * 1024 * 1024,
          env: {
            ...process.env,
            LEAK_MATRIX_CANARY: CANARY,
            DD_TRACE_DEBUG: 'true',
            DD_TELEMETRY_HEARTBEAT_INTERVAL: '1',
            DD_RUNTIME_METRICS_FLUSH_INTERVAL: '200',
          },
        },
        (error, stdout, stderr) => {
          agent.close();

          const line = stdout.split('\n').find((text) => text.startsWith('LEAK_MATRIX_RESULT '));

          if (line === undefined) {
            reject(
              new Error(`the driver for ${row} produced no result: ${error?.message ?? stderr}`)
            );
            return;
          }

          const result = JSON.parse(line.slice('LEAK_MATRIX_RESULT '.length)) as Pick<
            Capture,
            'traces' | 'errors' | 'reports'
          >;

          resolve({
            ...result,
            spans,
            other,
            log: `${stdout.replace(line, '')}${stderr}`,
          });
        }
      );
    });
  });
}

function outputOf(capture: Capture, column: Column): string {
  if (column === 'tracer log') {
    return capture.log;
  }

  if (column === 'telemetry and runtime metrics') {
    return capture.other.join('\n');
  }

  const id = capture.traces[column];

  return JSON.stringify(capture.spans.filter((span) => span['trace_id'] === id));
}

function expectClean(output: string, where: string): void {
  for (const form of FORMS) {
    expect(output.includes(form), `${where}: the canary reached the output`).toBe(false);
  }
}

function expectRendered(output: string, mentions: readonly string[], where: string): void {
  expect(
    mentions.some((mention) => output.includes(mention)),
    `${where}: the output never mentions the value`
  ).toBe(true);
}

const captures = new Map<string, Capture>();
const CONTROL = 'control';

beforeAll(async () => {
  ensureBuilt();

  const runs = await Promise.all([
    run('raw', false).then((capture) => [CONTROL, capture] as const),
    ...ROWS.map(([row]) => run(row, true).then((capture) => [row, capture] as const)),
  ]);

  for (const [name, capture] of runs) {
    captures.set(name, capture);
  }
}, 180_000);

function capture(name: string): Capture {
  const found = captures.get(name);

  if (found === undefined) {
    throw new Error(`no capture for ${name}`);
  }

  return found;
}

describe('the control: a raw string, nothing installed', () => {
  it('ran every column, each in a trace with spans in it', () => {
    const control = capture(CONTROL);

    expect(control.errors).toEqual([]);
    for (const column of TRACE_COLUMNS) {
      expect(outputOf(control, column).length, column).toBeGreaterThan(2);
    }
  });

  for (const column of COLUMNS) {
    if (NOT_CAPTURED.has(column)) {
      it(`${column}: the agent records nothing of the value`, () => {
        expect(outputOf(capture(CONTROL), column)).not.toContain(CANARY);
      });
    } else {
      it(`${column}: captures the value`, () => {
        expect(outputOf(capture(CONTROL), column)).toContain(CANARY);
      });
    }
  }
});

describe.each(ROWS)('the leak matrix, for a %s value, installed', (row, mentions) => {
  it('ran every column and scrubbed through the package', () => {
    const installed = capture(row);

    expect(installed.errors).toEqual([]);
    expect(installed.reports.length).toBeGreaterThan(0);
    expect(installed.reports.every((report) => !report.failed)).toBe(true);
  });

  for (const column of COLUMNS) {
    it(column, () => {
      const output = outputOf(capture(row), column);
      const where = `${row}: ${column}`;

      if (PRINT) {
        process.stderr.write(`\n[${where}]\n${output.slice(0, 1_500)}\n`);
      }

      expectClean(output, where);

      if (!NOT_CAPTURED.has(column) && NOT_CAPTURED_FOR[row]?.has(column) !== true) {
        expectRendered(output, mentions, where);
      }
    });
  }
});
