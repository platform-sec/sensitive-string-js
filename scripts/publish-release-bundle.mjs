#!/usr/bin/env node
/**
 * Publish the exact tarballs in a release bundle, and prove npm holds them.
 *
 *   node scripts/publish-release-bundle.mjs --bundle signed-release-bundle
 *   node scripts/publish-release-bundle.mjs --bundle release-bundle --dry-run
 *
 * This replaces `changeset publish --from-pack-dir`, which hands each tarball
 * to `pnpm publish <tarball>`. pnpm 9.0.0 ignores that argument and packs the
 * package directory instead, and the publish job never builds, so the first
 * release went out as four packages with no `dist`: valid provenance, a green
 * job, and nothing to import. `npm publish <tarball>` uploads the file as given.
 *
 * Every entry is checked by its bytes, not by an exit code:
 *
 * - `--dry-run` asks npm what it would upload and requires the integrity it
 *   reports to be the tarball's own. pnpm's dry run of the broken path reported
 *   3 files where the tarball held 43, so this is the check that fails first.
 * - A real run publishes, then reads the version back from the registry and
 *   requires its `dist.integrity` to be the tarball's. A version npm already
 *   holds is accepted only when its integrity matches, so a re-run after a
 *   partial failure resumes instead of failing, and a mismatch is never
 *   papered over.
 *
 * A real run also creates the annotated `<name>@<version>` tag for every
 * entry, `tag-only` ones included, which the workflow then pushes.
 */
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const registry = 'https://registry.npmjs.org';

function parseArguments(argv) {
  const options = { bundle: null, dryRun: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--') continue;
    if (argument === '--bundle') {
      options.bundle = argv[index + 1] ?? null;
      index += 1;
    } else if (argument === '--dry-run') {
      options.dryRun = true;
    } else {
      throw new Error(`Unknown argument: ${argument}`);
    }
  }
  if (options.bundle === null) throw new Error('--bundle is required');
  return options;
}

async function sha512(filename) {
  const bytes = await readFile(filename);
  return `sha512-${createHash('sha512').update(bytes).digest('base64')}`;
}

/** The registry's record of one version, or null while it does not exist. */
async function registryVersion(name, version) {
  const url = `${registry}/${encodeURIComponent(name).replace('%40', '@')}/${version}`;
  const response = await fetch(url, { headers: { 'cache-control': 'no-cache' } });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  return response.json();
}

/** Wait out registry propagation, which took about a minute on the first release. */
async function awaitRegistryVersion(name, version) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const record = await registryVersion(name, version);
    if (record !== null) return record;
    await new Promise((resolve) => setTimeout(resolve, 10_000));
  }
  throw new Error(`${name}@${version} was published but the registry never served it`);
}

async function npmPublish(tarball, entry, dryRun) {
  const args = ['publish', tarball, '--json', '--access', entry.access, '--tag', entry.tag];
  if (dryRun) args.push('--dry-run');
  const { stdout } = await run('npm', args, { maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(stdout);
}

async function tagExists(tag) {
  try {
    await run('git', ['rev-parse', '--verify', '--quiet', `refs/tags/${tag}`]);
    return true;
  } catch {
    return false;
  }
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const bundle = path.resolve(options.bundle);
  const planDocument = JSON.parse(await readFile(path.join(bundle, 'publish-plan.json'), 'utf8'));
  const problems = [];

  // Chunks are in dependency order, so a chunk starts only once the one
  // before it is on the registry.
  for (const chunk of planDocument.plan) {
    for (const entry of chunk) {
      const key = `${entry.name}@${entry.version}`;

      if (entry.kind === 'publish') {
        const tarball = path.resolve(bundle, entry.tarball.path);
        const expected = await sha512(tarball);

        if (options.dryRun) {
          const report = await npmPublish(tarball, entry, true);
          if (report.integrity !== expected) {
            problems.push(
              `${key}: npm would upload ${report.integrity} (${report.entryCount} files), ` +
                `not the packed tarball ${expected}`
            );
          } else {
            console.log(
              `ok    ${key} would upload the packed tarball (${report.entryCount} files)`
            );
          }
          continue;
        }

        const existing = await registryVersion(entry.name, entry.version);
        if (existing === null) {
          await npmPublish(tarball, entry, false);
        }

        const record = existing ?? (await awaitRegistryVersion(entry.name, entry.version));
        if (record.dist?.integrity !== expected) {
          problems.push(
            `${key}: the registry holds ${record.dist?.integrity}, not the signed tarball ${expected}`
          );
          continue;
        }
        console.log(
          `ok    ${key} ${existing === null ? 'published' : 'already published'}, bytes match`
        );
      } else if (entry.kind !== 'tag-only') {
        problems.push(`${key} has unknown publish-plan kind ${JSON.stringify(entry.kind)}`);
        continue;
      }

      if (!options.dryRun && !(await tagExists(key))) {
        await run('git', ['tag', '-a', key, '-m', key]);
      }
    }

    if (problems.length > 0) break;
  }

  if (problems.length > 0) {
    for (const problem of problems) console.error(`FAIL  ${problem}`);
    process.exitCode = 1;
  }
}

await main();
