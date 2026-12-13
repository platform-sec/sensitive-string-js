/*
 * One row of the leak matrix: one shape of value, put through every capture
 * path `dd-trace` has, in one process.
 *
 * Run by `leak-matrix.test.ts`, never by a person. argv[2] is a spec as JSON;
 * the result is one `LEAK_MATRIX_RESULT` line on stdout. A child process for
 * the reason `driver.cjs` gives: the agent patches modules on the way in and
 * does not instrument under a Vitest worker's ESM entry point.
 *
 * The canary arrives through the environment, never argv, so a process listing
 * or an error that echoes argv cannot be what puts it in the output.
 *
 * Every column runs in a trace of its own, and the result names the trace id
 * each column produced, so the test can tell which spans belong to which
 * column without relying on span names the agent chooses.
 */
'use strict';

const spec = JSON.parse(process.argv[2] || '{}');
const CANARY = process.env.LEAK_MATRIX_CANARY;

if (typeof CANARY !== 'string' || CANARY === '') {
  throw new Error('the leak driver needs LEAK_MATRIX_CANARY');
}

const { createRequire } = require('node:module');
const core = require('@platform-sec/sensitive-string-core');
const lite = createRequire(require.resolve('@platform-sec/sensitive-string-core'))(
  '@platform-sec/sensitive-string-lite'
);

const CTX = { name: 'leak-matrix', reason: 'building a shape' };

const ApiKey = lite.createSensitive({
  policies: {
    credential: {
      name: 'credential',
      redact: () => '[api-key]',
      requireConstantTimeEquals: true,
    },
  },
});

/** One shape of value per row. `raw` is the plaintext itself. */
function make() {
  switch (spec.row) {
    case 'SensitiveString':
      return new core.SensitiveString(CANARY, 'credential', 'api_key');
    case 'sealed':
      return new core.SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    case 'derived':
      return new core.SensitiveString(CANARY.slice(0, 10), 'credential', 'api_key').concat(
        new core.SensitiveString(CANARY.slice(10), 'credential', 'api_key'),
        CTX
      );
    case 'createSensitive() class':
      return new ApiKey(CANARY, 'credential', 'api_key');
    case 'cleared': {
      const value = new core.SensitiveString(CANARY, 'credential', 'api_key');
      value.clear(CTX);
      return value;
    }
    case 'raw':
      return CANARY;
    default:
      throw new Error(`unknown row ${spec.row}`);
  }
}

const raw = spec.row === 'raw';
/**
 * Free text: what a message, a note or a stack carries. A raw secret there is
 * outside what key-based scrubbing claims, so the raw row puts none there. The
 * control does, since its job is to prove each column captures at all.
 */
function text(value) {
  return raw && !spec.control ? '(no value)' : String(value);
}
/**
 * The key a value sits under. A raw string goes under a name the denylist
 * covers, since that is the only thing that can catch it; a wrapped value goes
 * under a neutral name, so its cell tests the structural redaction rather than
 * the denylist.
 */
const KEY = raw ? 'password' : 'probe';

const tracer = require('dd-trace');

tracer.init({
  service: 'leak-matrix',
  url: spec.agentUrl,
  flushInterval: 100,
  startupLogs: true,
  plugins: true,
  // Inbound baggage under any key becomes a trace tag. One line of
  // configuration, like `headerTags`, and the one way baggage reaches a span.
  baggageTagKeys: ['*'],
  // Sent through the agent URL as `/dogstatsd/v2/proxy`, so the stand-in
  // agent receives them with everything else.
  runtimeMetrics: true,
  // The control captures the same headers through the agent's own option; an
  // installed row names them the way the README does, through `captureHeaders`.
  ...(spec.install ? {} : { headerTags: ['authorization', 'x-probe'] }),
});

const result = { traces: {}, reports: [], degraded: [], errors: [] };

if (spec.install) {
  const { installSensitiveScrubbing } = require('../../dist/install.js');

  installSensitiveScrubbing(tracer, {
    captureHeaders: ['authorization', 'x-probe'],
    onScrub(report) {
      result.reports.push({ kind: report.kind, failed: report.failed });
    },
    onDegraded(message) {
      result.degraded.push(message);
    },
  });
}

const http = require('node:http');
const express = require('express');

/** What the application does with the value, per route. */
function application() {
  const app = express();

  app.use(express.json());

  app.get('/error', () => {
    const value = make();
    throw Object.assign(new Error(`request failed for ${text(value)}`), { [KEY]: value });
  });

  app.get('/cause', () => {
    const value = make();
    throw new Error('request failed', {
      cause: Object.assign(new Error(`inner ${text(value)}`), { [KEY]: value }),
    });
  });

  // A response header as well, for a wrapped value only: the raw row's header
  // is a request `authorization`, and the response has none to mirror it.
  app.get('/headers', (request, response) => {
    if (!raw) {
      response.setHeader('x-probe', String(make()));
    }
    response.send('ok');
  });

  app.all('/request', (request, response) => {
    response.send('ok');
  });

  app.get('/user', (request, response) => {
    tracer.setUser({ id: 'u1', [KEY]: make() });
    response.send('ok');
  });

  app.get('/baggage', (request, response) => {
    response.send('ok');
  });

  // Responds without logging, so the express default handler's `console.error`
  // of the stack does not stand in for something the tracer wrote.
  app.use((error, request, response, next) => {
    void next;
    response.status(500).send('failed');
  });

  return app;
}

function request(port, path, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const client = http.request({ host: '127.0.0.1', port, method, path, headers }, (response) => {
      response.resume();
      response.on('end', resolve);
    });

    client.on('error', reject);
    client.end(body);
  });
}

/** Run one column in a trace of its own and remember that trace's id. */
async function column(name, body) {
  await tracer.trace(`matrix.${name}`, async (span) => {
    result.traces[name] = span.context().toTraceId();
    try {
      await body(span);
    } catch (error) {
      result.errors.push(`${name}: ${error && error.message}`);
    }
  });
}

async function main() {
  const app = application();
  const server = await new Promise((resolve) => {
    const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
  });
  const port = server.address().port;

  try {
    await column('error', () => request(port, '/error'));
    await column('cause', () => request(port, '/cause'));

    await column('tags', (span) => {
      const value = make();
      span.setTag(`probe.${KEY}`, value);
      span.addTags({ 'probe.nested': { [KEY]: value, note: 'keep-me' } });
      // A cleared value refuses `serialize()`, which is the point of clearing.
      if (!raw && spec.row !== 'cleared') {
        span.setTag('probe.serialized', value.serialize(CTX));
      }
      const child = tracer.startSpan('matrix.tags.child', {
        childOf: span,
        tags: { [`probe.${KEY}`]: value },
      });
      child.finish();
    });

    await column('events', (span) => {
      const value = make();
      span.addEvent('probe', { [KEY]: value, note: `probe ${text(value)}` });
      span.recordException(
        Object.assign(new Error(`failed for ${text(value)}`), { [KEY]: value }),
        { [KEY]: value }
      );
    });

    await column('links', (span) => {
      const value = make();
      const other = tracer.startSpan('matrix.links.other');
      other.finish();
      span.addLink({ context: other.context(), attributes: { [KEY]: value, note: text(value) } });
    });

    // A header, the query string and a body, one request each, so a column
    // that captures nothing is not covered by a neighbour that does. The query
    // uses `cookie` for the raw row: the agent's own obfuscator already covers
    // `password`, and would make the control pass for the wrong reason.
    await column('headers', () =>
      request(port, '/headers', {
        headers: raw ? { authorization: `Bearer ${CANARY}` } : { 'x-probe': String(make()) },
      })
    );

    await column('query', () =>
      request(port, `/request?${raw ? 'cookie' : 'probe'}=${encodeURIComponent(String(make()))}`)
    );

    await column('body', () =>
      request(port, '/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ [KEY]: make() }),
      })
    );

    await column('user', () => request(port, '/user'));

    await column('baggage', () => {
      tracer.setBaggageItem(KEY, String(make()));
      return request(port, '/baggage', {
        headers: { baggage: `${KEY}=${encodeURIComponent(String(make()))}` },
      });
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  // There is no public flush. `flushInterval` is 100ms above, and telemetry's
  // heartbeat is shortened through the environment.
  await new Promise((resolve) => setTimeout(resolve, spec.settleMs || 1500));

  process.stdout.write(`LEAK_MATRIX_RESULT ${JSON.stringify(result)}\n`);
  process.exit(0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
