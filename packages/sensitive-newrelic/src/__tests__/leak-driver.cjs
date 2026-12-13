/*
 * One row of the leak matrix, in its own process, against a real collector.
 *
 * Run by `leak-matrix.test.ts`, never by a person. Everything it needs arrives
 * in the `LEAK_MATRIX_SPEC` environment variable, which is read and deleted
 * before the agent loads, so neither the canary nor the spec reaches the
 * agent's environment facts. The spec is
 * `{ home, collectorPort, ca, row, integration, canary, columns, level, stock }`,
 * where `columns` maps each column's name to its witness.
 *
 * The agent runs in its ordinary mode, not the serverless one `driver.cjs`
 * uses, because the connect payload (the configuration the agent reports) and
 * the agent's own log only exist for a connected agent. It talks HTTPS to a
 * collector the test runs on 127.0.0.1, trusting that collector's certificate
 * through the agent's own `certificates` option, and makes no other request
 * that leaves the machine: the cloud metadata lookups are off.
 *
 * Columns run one at a time, each in its own inbound transaction. Before each,
 * the driver tells the collector and the agent's log which column comes next;
 * after each, it forces a harvest and waits for it, so every byte the agent
 * sends or logs between two marks belongs to one column. One harvest per
 * column also means one transaction trace per column, where a single harvest
 * keeps only the slowest.
 *
 * CommonJS on purpose, for the reason `driver.cjs` gives: the agent must be
 * required before the modules it instruments.
 */
'use strict';

const { closeSync, fstatSync, openSync, readSync } = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { createRequire } = require('node:module');
const { join } = require('node:path');
const { Writable } = require('node:stream');

const spec = JSON.parse(process.env.LEAK_MATRIX_SPEC || '{}');
delete process.env.LEAK_MATRIX_SPEC;

const CANARY = spec.canary;

if (typeof CANARY !== 'string' || CANARY === '' || typeof spec.columns !== 'object') {
  throw new Error('the row spec needs a canary and its columns');
}

const corePath = require.resolve('@platform-sec/sensitive-string-core');
const { SensitiveString } = require(corePath);
const { createSensitive } = createRequire(corePath)('@platform-sec/sensitive-string-lite');
const integration = require(join(__dirname, '..', '..', 'dist', 'index.js'));

const CTX = { name: 'leak-matrix', reason: 'building a shape' };

const ApiKey = createSensitive({
  policies: {
    credential: { name: 'credential', redact: () => '[api-key]', requireConstantTimeEquals: true },
  },
});

/**
 * The shape of value one cell puts in its position, made fresh per column so
 * no column sees another's state. A control and the raw row put the canary
 * itself there.
 */
function makeValue() {
  switch (spec.row) {
    case 'SensitiveString':
      return new SensitiveString(CANARY, 'credential', 'api_key');
    case 'sealed':
      return new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    case 'derived':
      // Neither source holds the whole canary; only the derivative does.
      return new SensitiveString(CANARY.slice(0, 12), 'credential', 'api_key').concat(
        new SensitiveString(CANARY.slice(12), 'credential', 'api_key'),
        CTX
      );
    case 'createSensitive() class':
      return new ApiKey(CANARY, 'credential', 'api_key');
    case 'cleared': {
      const value = new SensitiveString(CANARY, 'credential', 'api_key');
      value.clear(CTX);
      return value;
    }
    case 'raw':
    case 'control':
      return CANARY;
    default:
      throw new Error(`unknown row ${spec.row}`);
  }
}

const raw = spec.row === 'raw';
const installed = spec.integration === true;

/**
 * Where the value goes. The raw row puts the canary under names the shared
 * denylist holds, which is what the generated exclusions exist for. Every other
 * row puts its value under names nothing denies, so what keeps it out is the
 * value's own redaction and not an exclusion that would drop it unseen.
 */
const KEY = raw ? 'password' : 'customerRef';
const HEADER = raw ? 'authorization' : 'x-customer-ref';
const RESPONSE_HEADER = raw ? 'set-cookie' : 'x-customer-ref';
const PARAM = raw ? 'token' : 'ref';

/** `sensitiveAttributes` where the README says to use it, the bag as is otherwise. */
const attrs = (bag) => (installed && !raw ? integration.sensitiveAttributes(bag) : bag);

const columns = Object.keys(spec.columns);

// The include an operator writes to see inbound query parameters, which takes
// `request.parameters.*` off destination NONE. It is exactly what an exact
// exclusion has to survive. `stock: true` leaves it out.
const include = spec.stock === true ? {} : { attributes: { include: ['request.parameters.*'] } };
const labelWitness = spec.columns['config: labels'];

const base = {
  app_name: ['leak-matrix'],
  license_key: 'x'.repeat(40),
  host: '127.0.0.1',
  port: spec.collectorPort,
  certificates: [spec.ca],
  // The opt-in the README's quick start writes, and the one the package exists
  // for: at stock defaults the agent records six harmless headers.
  allow_all_headers: true,
  ...include,
  logging: {
    enabled: true,
    filepath: join(spec.home, 'newrelic_agent.log'),
    level: spec.level || 'info',
  },
  // Every transaction sampled, so every column has its spans. The adaptive
  // default samples about ten a minute and the later columns would have none.
  distributed_tracing: { enabled: true, sampler: { root: 'always_on' } },
  span_events: { enabled: true },
  // Every transaction is traced, so `transaction_sample_data` is a capture too.
  transaction_tracer: { transaction_threshold: 0 },
  utilization: {
    detect_aws: false,
    detect_azure: false,
    detect_gcp: false,
    detect_pcf: false,
    detect_docker: false,
    detect_kubernetes: false,
  },
};

if (labelWitness !== undefined) {
  base.labels = { tenant: labelWitness, [KEY]: makeValue() };
}

// As the README's quick start: the generated fragment spread over the
// operator's own configuration, its `attributes` section carried through.
global.__leakMatrixConfig = installed
  ? { ...base, ...integration.sensitiveAgentConfig({}, base) }
  : base;

process.env.NEW_RELIC_HOME = spec.home;
const newrelic = require('newrelic');

// No harvest but the driver's own (see `main`). The agent's initial harvest, a
// second after connecting, took a slow first column's data and was still
// posting it when that column's forced harvest found nothing left and returned.
// The schema drops this key from a configuration file, so it is set here,
// before the connect that reads it.
newrelic.agent.config.no_immediate_harvest = true;
const agentLogger = require('newrelic/lib/logger');

/** A bare TCP responder, so an outbound call starts no second transaction. */
function startBareServer() {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      socket.once('data', () => {
        socket.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

let bare;

/**
 * What the handler does with the value, per column. Each gets the column's
 * value and its witness, a harmless string recorded beside the value so a
 * column that captured nothing is told apart from one that captured cleanly.
 */
const COLUMNS = {
  'error message': (value, witness) => {
    newrelic.noticeError(new Error(`failed for ${value} ${witness}`));
  },
  'noticeError(value)': (value, witness) => {
    newrelic.addCustomAttribute('tenant', witness);
    newrelic.noticeError(value);
  },
  'error property': (value, witness) => {
    newrelic.noticeError(Object.assign(new Error(`failed ${witness}`), { [KEY]: value }));
  },
  'error cause': (value, witness) => {
    newrelic.noticeError(new Error(`failed ${witness}`, { cause: raw ? { [KEY]: value } : value }));
  },
  'error cause chain': (value, witness) => {
    newrelic.noticeError(
      new Error(`failed ${witness}`, { cause: new Error(`inner failure for ${value}`) })
    );
  },
  'noticeError attributes': (value, witness) => {
    newrelic.noticeError(new Error(`failed ${witness}`), attrs({ [KEY]: value, tenant: witness }));
  },
  addCustomAttribute: (value, witness) => {
    newrelic.addCustomAttribute('tenant', witness);
    // Interpolated, which is what an application does once it finds that the
    // wrapped value itself is dropped.
    newrelic.addCustomAttribute(KEY, `${value}`);
  },
  addCustomAttributes: (value, witness) => {
    newrelic.addCustomAttributes(attrs({ [KEY]: value, tenant: witness }));
  },
  addCustomSpanAttribute: (value, witness) => {
    newrelic.addCustomSpanAttribute('tenant', witness);
    newrelic.addCustomSpanAttribute(KEY, `${value}`);
  },
  recordCustomEvent: (value, witness) => {
    newrelic.recordCustomEvent('LeakMatrix', attrs({ [KEY]: value, tenant: witness }));
  },
  'recordCustomEvent through sensitiveAttributes': (value, witness) => {
    // The raw row's bag through the helper the README offers for attributes.
    const bag = { [KEY]: value, tenant: witness };
    newrelic.recordCustomEvent(
      'LeakMatrix',
      installed ? integration.sensitiveAttributes(bag) : bag
    );
  },
  recordLogEvent: (value, witness) => {
    newrelic.recordLogEvent(
      raw
        ? { message: `login ${witness}`, level: 'info', [KEY]: value }
        : {
            message: `login ${value} ${witness}`,
            level: 'info',
            [KEY]: value,
            error: new Error(`failed for ${value}`),
          }
    );
  },
  'pino forwarding': (value, witness) => {
    const pino = createRequire(corePath)('pino');
    const logger = pino(
      {},
      new Writable({
        write(_chunk, _encoding, done) {
          done();
        },
      })
    );
    logger.info({ [KEY]: value }, raw ? `login ${witness}` : `login ${value} ${witness}`);
  },
  setUserID: (value, witness) => {
    newrelic.addCustomAttribute('tenant', witness);
    newrelic.setUserID(value);
  },
  'outbound http': (value, witness) =>
    new Promise((resolve, reject) => {
      const { port } = bare.address();
      const query = encodeURIComponent(String(value));
      const request = http.get(
        `http://127.0.0.1:${port}/out/${witness}?${PARAM}=${query}`,
        { headers: { [HEADER]: `Bearer ${value}` } },
        (response) => {
          response.resume();
          response.on('end', resolve);
        }
      );
      request.on('error', reject);
    }),
  // The positions the inbound request and its response carry, set by `request()`
  // and the server. The labels column is the connect payload, sent at startup.
  'request headers': () => {},
  'query parameters': () => {},
  'config: labels': () => {},
};

/** The inbound request, with the value or the canary in every position it has. */
function request(port, column, value, witness) {
  const secret = String(value);
  const headers = { 'content-type': 'application/json', 'x-witness': witness };
  let path = `/pay/${witness}`;
  let body = '{}';

  if (column === 'request headers') {
    headers[HEADER] = `Bearer ${secret}`;
    if (raw) {
      headers.cookie = `session=${secret}`;
      headers['x-api-key'] = secret;
    }
    body = JSON.stringify({ [KEY]: secret });
  }

  if (column === 'query parameters') {
    path += `?${PARAM}=${encodeURIComponent(secret)}&tenant=${witness}`;
  }

  return new Promise((resolve, reject) => {
    const outgoing = http.request(
      { host: '127.0.0.1', port, path, method: 'POST', headers },
      (response) => {
        response.resume();
        response.on('end', resolve);
      }
    );
    outgoing.on('error', reject);
    outgoing.end(body);
  });
}

/** Tell the collector and the agent's log which column comes next. */
function mark(column) {
  agentLogger.info('LEAK_MATRIX_COLUMN %s', column);

  return new Promise((resolve, reject) => {
    const outgoing = https.request(
      {
        host: '127.0.0.1',
        port: spec.collectorPort,
        path: `/mark?column=${encodeURIComponent(column)}`,
        method: 'POST',
        ca: spec.ca,
      },
      (response) => {
        response.resume();
        response.on('end', resolve);
      }
    );
    outgoing.on('error', reject);
    outgoing.end();
  });
}

function harvest() {
  return new Promise((resolve) => newrelic.agent.forceHarvestAll(resolve));
}

async function main() {
  await new Promise((resolve, reject) => {
    newrelic.agent.once('started', resolve);
    newrelic.agent.once('errored', reject);
  });

  // The periodic harvests off too. A send that one of them had in flight when a
  // forced harvest began would finish it early and post under the next mark.
  newrelic.agent.harvester.stop();

  bare = await startBareServer();

  let current;
  const server = http.createServer((incoming, response) => {
    incoming.resume();
    incoming.on('end', async () => {
      const { column, value, witness } = current;
      try {
        await COLUMNS[column](value, witness);
      } finally {
        if (column === 'request headers') {
          response.setHeader(RESPONSE_HEADER, `session=${value}`);
        }
        response.writeHead(500);
        response.end('no');
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  for (const column of columns) {
    if (COLUMNS[column] === undefined) {
      throw new Error(`unknown column ${column}`);
    }

    await mark(column);
    current = { column, value: makeValue(), witness: spec.columns[column] };

    // The transaction ends after the client has read the response, and a
    // harvest that starts before it ends has nothing of it to send.
    const finished = new Promise((resolve) => newrelic.agent.once('transactionFinished', resolve));
    await request(server.address().port, column, current.value, current.witness);
    await finished;
    await harvest();
  }

  await mark('shutdown');
  await new Promise((resolve) => server.close(resolve));
  await new Promise((resolve) => bare.close(resolve));
  await new Promise((resolve) =>
    newrelic.shutdown({ collectPendingData: true, waitForIdle: true, timeout: 10_000 }, resolve)
  );
  await flushLog();
  process.stdout.write('ROW DONE\n');
}

/**
 * Wait for the agent's log to reach the file. The logger is a stream piped to
 * the file, and `process.exit` drops what it still holds: a `trace` log was
 * cut off after one 60 MB line, and a cell reading it would have passed on a
 * log it never saw.
 */
async function flushLog() {
  const file = join(spec.home, 'newrelic_agent.log');
  agentLogger.info('LEAK_MATRIX_END');

  for (let waited = 0; waited < 20_000; waited += 25) {
    if (tail(file).includes('LEAK_MATRIX_END')) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }

  throw new Error('the agent log never reached its end mark');
}

/** The last few kilobytes of a file, which a 60 MB `trace` log makes worth not rereading. */
function tail(file) {
  const fd = openSync(file, 'r');
  try {
    const { size } = fstatSync(fd);
    const length = Math.min(size, 4096);
    const buffer = Buffer.alloc(length);
    readSync(fd, buffer, 0, length, size - length);
    return buffer.toString('utf8');
  } finally {
    closeSync(fd);
  }
}

main().then(
  () => process.exit(0),
  (error) => {
    process.stderr.write(`${error && error.stack ? error.stack : String(error)}\n`);
    process.exit(1);
  }
);
