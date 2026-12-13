import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { resolve } from 'node:path';

import { AGE_KEY, FAKE_SOPS, enc, scratch, write } from './fixtures.js';

/**
 * What Node prints about a decrypt when the user raises its log level.
 *
 * `NODE_DEBUG=child_process` makes Node log every `spawn` call's options,
 * environment included, to stderr. This package hands the age identity to
 * sops as `SOPS_AGE_KEY` in the child's environment, so with that namespace on
 * the identity is printed in full on every decrypt, in the `env` object, and
 * again in the `envPairs` list when the environment is short enough that
 * `util.inspect` does not cut that list off. The decrypted document is not:
 * Node logs the spawn, not the pipes.
 *
 * Pinned rather than fixed, since the alternatives are worse (README, "The
 * decryption key"). If a Node release stops logging the environment, the
 * first test fails and the README paragraph can go.
 *
 * Runs the built package in a child process, so the debug output is Node's
 * own and nothing in this test runner sits in between.
 */

const CANARY = 'LEAKED_SECRET_c5_sops';
const PACKAGE = resolve(FAKE_SOPS, '../../..');
const DIR = scratch();

afterAll(() => {
  rmSync(DIR, { recursive: true, force: true });
});

const DOC = write(
  DIR,
  'secrets.enc.json',
  JSON.stringify({ db: { password: enc(CANARY) }, sops: { version: '3.9.4' } })
);

const CHILD = `
const { createRequire } = require('node:module');
const load = createRequire(${JSON.stringify(`${PACKAGE}/package.json`)});
const { SopsSecretSource } = load('./dist/index.js');
const { SensitiveString } = load('@platform-sec/sensitive-string-core');
const source = new SopsSecretSource({
  binary: ${JSON.stringify(FAKE_SOPS)},
  ageKey: new SensitiveString(${JSON.stringify(AGE_KEY)}, 'credential', 'age-identity'),
  cache: { ttl: 0 },
});
source.getAll(${JSON.stringify(DOC)}, { fallback: 'credential' }).then(
  (record) => process.stdout.write('LOADED ' + record.fields.size + '\\n'),
  (error) => { process.stdout.write('FAILED ' + error.name + '\\n'); process.exitCode = 1; }
);
`;

function decrypt(nodeDebug: string | undefined): { stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env['NODE_DEBUG'];
  delete env['SOPS_AGE_KEY'];

  if (nodeDebug !== undefined) {
    env['NODE_DEBUG'] = nodeDebug;
  }

  const result = spawnSync(process.execPath, ['-e', CHILD], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  });

  return { stdout: result.stdout, stderr: result.stderr };
}

describe('NODE_DEBUG=child_process', () => {
  it('prints the age identity, which this package puts in the child environment', () => {
    const { stdout, stderr } = decrypt('child_process');

    expect(stdout).toContain('LOADED 1');
    expect(stderr).toContain('CHILD_PROCESS');
    expect(stderr).toContain(`SOPS_AGE_KEY: '${AGE_KEY}'`);
  });

  it('prints no form of the decrypted value', () => {
    const { stdout, stderr } = decrypt('child_process,stream,net');

    expect(stdout).toContain('LOADED 1');
    expect(stderr).toContain('CHILD_PROCESS');
    expect(stderr).toContain('STREAM');

    for (const form of [
      CANARY,
      Buffer.from(CANARY).toString('base64').slice(0, 16),
      Buffer.from(CANARY).toString('hex'),
    ]) {
      expect(stderr).not.toContain(form);
      expect(stdout).not.toContain(form);
    }
  });

  it('is what it takes: without it, neither the identity nor the value is printed', () => {
    const { stdout, stderr } = decrypt(undefined);

    expect(stdout).toContain('LOADED 1');
    expect(stderr).not.toContain(AGE_KEY);
    expect(stderr).not.toContain(CANARY);
  });
});
