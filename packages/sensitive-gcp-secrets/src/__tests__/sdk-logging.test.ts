import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * What the Secret Manager client logs about a payload, pinned.
 *
 * `@google-cloud/secret-manager` logs every call's request and response at
 * INFO through `google-logging-utils` when `GOOGLE_SDK_NODE_LOGGING` matches
 * `secret-manager` (`all`, `*` and `secret-manager` all do). The response is
 * the `AccessSecretVersionResponse`, written with `%j`, so the payload's bytes
 * reach stderr as a decimal list: `"data":{"type":"Buffer","data":[76,69,...]}`.
 * That happens inside the client before this package sees the response, on
 * both transports, so nothing here can stop it. The README says so, and this
 * test fails when a client release changes the behaviour either way.
 *
 * Measured on `@google-cloud/secret-manager` 7.2.0 and google-gax 6.16.0.
 * gRPC tracing (`GRPC_TRACE=all GRPC_VERBOSITY=DEBUG`) and
 * `NODE_DEBUG=http,https,net,tls,http2` logged no payload in the same
 * measurement; they are not run here.
 */

const CANARY = 'LEAKED_SECRET_c5_gcp';
const DECIMAL = [...Buffer.from(CANARY)].join(',');
// `__dirname`, because this package emits CommonJS and `import.meta` is refused there.
const PACKAGE = resolve(__dirname, '../..');

/** A child that reads one secret through the real client over REST, from a local server. */
const CHILD = `
import { createServer } from 'node:http';
import { SecretManagerServiceClient } from '@google-cloud/secret-manager';

const value = process.env.PIN_CANARY;
const server = createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({
    name: 'projects/p1/secrets/s/versions/1',
    payload: { data: Buffer.from(value).toString('base64') },
  }));
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

const client = new SecretManagerServiceClient({
  fallback: true,
  protocol: 'http',
  apiEndpoint: '127.0.0.1',
  port: server.address().port,
  projectId: 'p1',
  authClient: {
    universeDomain: 'googleapis.com',
    getRequestHeaders: async () => new Headers(),
    fetch: (url, init) => fetch(url, { method: init.method, headers: init.headers, signal: init.signal }),
  },
});
const [response] = await client.accessSecretVersion({ name: 'projects/p1/secrets/s/versions/latest' });
console.log('READ', response.payload.data.length);
await client.close();
server.close();
`;

function run(env: Readonly<Record<string, string>>): string {
  const { GOOGLE_SDK_NODE_LOGGING: _inherited, ...base } = process.env;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD], {
    cwd: PACKAGE,
    env: { ...base, PIN_CANARY: CANARY, METADATA_SERVER_DETECTION: 'none', ...env },
    encoding: 'utf8',
    timeout: 8000,
  });

  // The read has to have happened, or an empty capture would pass.
  expect(result.stdout).toContain(`READ ${String(CANARY.length)}`);

  return `${result.stdout}\n${result.stderr}`;
}

describe('the Secret Manager client logging', () => {
  it('writes the payload bytes to stderr when GOOGLE_SDK_NODE_LOGGING matches it', () => {
    const output = run({ GOOGLE_SDK_NODE_LOGGING: 'secret-manager' });

    expect(output).toContain('accessSecretVersion response');
    expect(output).toContain(DECIMAL);
  });

  it('writes nothing of the payload with the variable unset', () => {
    const output = run({});

    expect(output).not.toContain(DECIMAL);
    expect(output).not.toContain(CANARY);
    expect(output).not.toContain(Buffer.from(CANARY).toString('base64').replace(/=+$/, ''));
  });
});
