import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { forbiddenTarballPaths, tarballEntries } from './tarball-contents.mjs';

let dir: string | undefined;

afterEach(() => {
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

function pack(files: Record<string, string>): Buffer {
  dir = mkdtempSync(path.join(tmpdir(), 'tarball-contents-'));
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(dir, 'package', name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  execFileSync('tar', ['czf', 'out.tgz', 'package'], { cwd: dir });
  return readFileSync(path.join(dir, 'out.tgz'));
}

describe('tarball contents', () => {
  it('lists every file a tarball holds', () => {
    const entries = tarballEntries(pack({ 'package.json': '{}', 'dist/index.js': '' }));

    expect(entries.toSorted()).toEqual(['package/dist/index.js', 'package/package.json']);
  });

  it('refuses tests, fixtures, benchmarks and environment files', () => {
    const entries = tarballEntries(
      pack({
        'package.json': '{}',
        'dist/index.js': '',
        'dist/__tests__/fixtures.js': '',
        'dist/fixtures/canary.js': '',
        'dist/client.test.js.map': '',
        'dist/__benchmarks__/gate.bench.js': '',
        '.env': '',
      })
    );

    expect(forbiddenTarballPaths(entries).toSorted()).toEqual([
      'package/.env',
      'package/dist/__benchmarks__/gate.bench.js',
      'package/dist/__tests__/fixtures.js',
      'package/dist/client.test.js.map',
      'package/dist/fixtures/canary.js',
    ]);
  });

  it('passes what a package ships, testing helpers included', () => {
    const entries = tarballEntries(
      pack({
        'package.json': '{}',
        'dist/testing.js': '',
        'dist/leak-scan.js': '',
        'dist/test-secret.d.ts': '',
        'README.md': '',
      })
    );

    expect(forbiddenTarballPaths(entries)).toEqual([]);
  });
});
