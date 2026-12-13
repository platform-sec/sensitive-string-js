#!/usr/bin/env node
/**
 * Keep the floor of every range from one workspace package to another at the
 * dependency's current version.
 *
 * Changesets rewrites a dependent's range only when the dependency's new
 * version falls outside it (`onlyUpdatePeerDependentsWhenOutOfRange`). Core
 * 0.7.1 would leave an integration at `^0.7.0`, and an integration released
 * with a name core added in 0.7.1 would install beside a core 0.7.0 without
 * it. Nothing would fail until the missing name was imported. Core and lite,
 * a `fixed` group, had the same gap between them first.
 *
 * Every internal runtime and peer range is covered, not only those of a
 * package being released: a range that is not released yet has no effect on a
 * consumer, and keeping every floor current means a dependent is always
 * released with one. Development ranges (`workspace:*`) are not checked.
 *
 * `pnpm release:version` runs this with `--write` straight after
 * `changeset version`, and `pnpm release:check` runs the comparison without
 * writing, so a hand edit to a range fails the check.
 */
import { realpathSync } from 'node:fs';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import semver from 'semver';

const rangeFields = ['dependencies', 'optionalDependencies', 'peerDependencies'];

async function readManifests(repoRoot) {
  const packagesDir = path.join(repoRoot, 'packages');
  const entries = await readdir(packagesDir, { withFileTypes: true });
  const manifests = new Map();

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const manifestPath = path.join(packagesDir, entry.name, 'package.json');
    const source = await readFile(manifestPath, 'utf8');
    const manifest = JSON.parse(source);
    manifests.set(manifest.name, { manifestPath, source, manifest });
  }

  return manifests;
}

/** Every runtime or peer range from one workspace package to another, with what its floor should be. */
async function fixedRanges(repoRoot) {
  const manifests = await readManifests(repoRoot);
  const ranges = [];

  for (const [name, dependent] of manifests) {
    for (const field of rangeFields) {
      for (const [dependencyName, range] of Object.entries(dependent.manifest[field] ?? {})) {
        const dependency = manifests.get(dependencyName);
        if (dependency === undefined || range.startsWith('workspace:')) continue;

        const version = dependency.manifest.version;
        ranges.push({ dependent, name, field, dependencyName, range, version });
      }
    }
  }

  return ranges;
}

function floorOf(range) {
  return semver.validRange(range) === null ? undefined : semver.minVersion(range)?.version;
}

/** One problem per range whose floor is not its dependency's current version. */
export async function checkFixedPeerFloors(repoRoot) {
  const problems = [];

  for (const { name, field, dependencyName, range, version } of await fixedRanges(repoRoot)) {
    if (floorOf(range) !== version) {
      problems.push(
        `${name} declares ${field} ${dependencyName}@${range}, whose floor is not ${version}, ` +
          `${dependencyName}'s version; run node scripts/fixed-peer-floors.mjs --write`
      );
    }
  }

  return problems;
}

/** Rewrite every such range to `^<shared version>`. Returns what changed. */
export async function writeFixedPeerFloors(repoRoot) {
  const changed = [];

  for (const { dependent, name, field, dependencyName, range, version } of await fixedRanges(
    repoRoot
  )) {
    if (floorOf(range) === version) continue;

    // Re-read, since an earlier range of the same manifest may have been written.
    const manifest = JSON.parse(await readFile(dependent.manifestPath, 'utf8'));
    manifest[field][dependencyName] = `^${version}`;
    await writeFile(dependent.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    changed.push(`${name} ${field} ${dependencyName}: ${range} -> ^${version}`);
  }

  return changed;
}

// Compared through `realpathSync`, for the reason given in source-versions.mjs.
if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const repoRoot = path.resolve(fileURLToPath(new URL('..', import.meta.url)));

  if (process.argv.includes('--write')) {
    const changed = await writeFixedPeerFloors(repoRoot);
    for (const line of changed) console.log(`wrote ${line}`);
    if (changed.length === 0)
      console.log("ok    every internal range starts at its dependency's version");
  } else {
    const problems = await checkFixedPeerFloors(repoRoot);
    for (const problem of problems) console.error(`FAIL  ${problem}`);
    if (problems.length > 0) process.exitCode = 1;
    else console.log("ok    every internal range starts at its dependency's version");
  }
}
