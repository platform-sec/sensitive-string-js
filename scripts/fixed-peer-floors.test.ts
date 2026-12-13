import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { checkFixedPeerFloors, writeFixedPeerFloors } from './fixed-peer-floors.mjs';

let root: string | undefined;

afterEach(() => {
  if (root !== undefined) rmSync(root, { recursive: true, force: true });
  root = undefined;
});

function workspace(manifests: Record<string, object>): string {
  root = mkdtempSync(path.join(tmpdir(), 'peer-floors-'));
  for (const [dir, manifest] of Object.entries(manifests)) {
    mkdirSync(path.join(root, 'packages', dir), { recursive: true });
    writeFileSync(path.join(root, 'packages', dir, 'package.json'), JSON.stringify(manifest));
  }
  return root;
}

const core = { name: 'core', version: '0.7.1' };

describe('internal range floors', () => {
  it('fails a peer range whose floor is below its dependency, and writes it up', async () => {
    const repo = workspace({
      core,
      axios: {
        name: 'sensitive-axios',
        version: '0.3.0',
        peerDependencies: { core: '^0.7.0', axios: '^1.7.0' },
        devDependencies: { core: 'workspace:*' },
      },
    });

    expect(await checkFixedPeerFloors(repo)).toHaveLength(1);
    expect(await writeFixedPeerFloors(repo)).toEqual([
      'sensitive-axios peerDependencies core: ^0.7.0 -> ^0.7.1',
    ]);
    expect(await checkFixedPeerFloors(repo)).toEqual([]);

    const written = JSON.parse(
      readFileSync(path.join(repo, 'packages/axios/package.json'), 'utf8')
    ) as { peerDependencies: Record<string, string>; devDependencies: Record<string, string> };
    expect(written.peerDependencies).toEqual({ core: '^0.7.1', axios: '^1.7.0' });
    expect(written.devDependencies).toEqual({ core: 'workspace:*' });
  });

  it('covers runtime dependencies and leaves third-party and current ranges alone', async () => {
    const repo = workspace({
      core,
      lite: { name: 'lite', version: '0.7.1', dependencies: {} },
      zod: {
        name: 'zod-adapter',
        version: '0.3.0',
        dependencies: { core: '^0.7.1', zod: '^4.0.0' },
      },
      fetch: { name: 'fetch', version: '0.2.0', dependencies: { lite: '^0.7.0' } },
    });

    expect(await checkFixedPeerFloors(repo)).toEqual([
      expect.stringContaining('fetch declares dependencies lite@^0.7.0'),
    ]);
  });
});
