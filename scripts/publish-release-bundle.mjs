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
 *
 * Authentication is chosen per package, by whether npm has the name at all:
 *
 * - A package npm already has publishes through trusted publishing, with no
 *   token in npm's environment. npm keeps a token as its fallback when the
 *   OIDC exchange fails, so withholding one is what makes a missing or wrong
 *   trusted publisher fail the run instead of publishing green on the token.
 *   The environment is rebuilt rather than trusted: whatever the job put in
 *   NODE_AUTH_TOKEN or in an `npm_config_*` credential is replaced or dropped.
 *   A token written literally into an npmrc file is the one route this cannot
 *   close. Disallowing tokens on the package closes it on npm's side.
 * - A name npm has never seen cannot have a trusted publisher, because npm
 *   attaches one only to an existing package. Its first version is published
 *   with NPM_FIRST_PUBLISH_TOKEN, handed to that one npm process and to no
 *   other. Its trusted publisher is configured afterwards, and from its next
 *   version on it takes the first path.
 */
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const registry = 'https://registry.npmjs.org';
const firstPublishToken = process.env['NPM_FIRST_PUBLISH_TOKEN'] ?? '';
// What setup-node exports when nothing else set NODE_AUTH_TOKEN. It authenticates nothing.
const placeholderToken = 'XXXXX-XXXXX-XXXXX-XXXXX';
// npm reads any `npm_config_<key>` variable as config, and leaves a registry-scoped key such as
// `npm_config_//registry.npmjs.org/:_authToken` unnormalized, so match the credential names
// anywhere in the key and in any case.
const npmCredentialVariable = /^npm_config_.*(auth|token|password)/i;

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

function registryUrl(name) {
  return `${registry}/${encodeURIComponent(name).replace('%40', '@')}`;
}

/** Whether npm has ever published this name, which decides how it is authenticated. */
async function packageExists(name) {
  const url = registryUrl(name);
  const response = await fetch(url, {
    headers: { accept: 'application/vnd.npm.install-v1+json', 'cache-control': 'no-cache' },
  });
  if (response.status === 404) return false;
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  return true;
}

/** The registry's record of one version, or null while it does not exist. */
async function registryVersion(name, version) {
  const url = `${registryUrl(name)}/${version}`;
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

/**
 * npm's environment for one publish. The first-publication token never reaches
 * npm under its own name, and reaches it as NODE_AUTH_TOKEN only for a first
 * publication. Every other npm process gets setup-node's placeholder there,
 * whatever the job set: the `.npmrc` setup-node writes reads its token from
 * that variable, so the placeholder is what npm falls back to, and it is
 * refused.
 */
function npmEnvironment(firstPublication) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (key === 'NPM_FIRST_PUBLISH_TOKEN' || npmCredentialVariable.test(key)) continue;
    env[key] = value;
  }
  env['NODE_AUTH_TOKEN'] = firstPublication ? firstPublishToken : placeholderToken;
  return env;
}

async function npmPublish(tarball, entry, { dryRun, firstPublication }) {
  const args = ['publish', tarball, '--json', '--access', entry.access, '--tag', entry.tag];
  if (dryRun) args.push('--dry-run');
  const { stdout } = await run('npm', args, {
    env: npmEnvironment(firstPublication),
    maxBuffer: 64 * 1024 * 1024,
  });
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
        const firstPublication = !(await packageExists(entry.name));
        const route = firstPublication
          ? 'first publication, with NPM_FIRST_PUBLISH_TOKEN'
          : 'trusted publishing';

        if (options.dryRun) {
          const report = await npmPublish(tarball, entry, {
            dryRun: true,
            firstPublication: false,
          });
          if (report.integrity !== expected) {
            problems.push(
              `${key}: npm would upload ${report.integrity} (${report.entryCount} files), ` +
                `not the packed tarball ${expected}`
            );
          } else {
            console.log(
              `ok    ${key} would upload the packed tarball (${report.entryCount} files) ` +
                `through ${route}`
            );
          }
          continue;
        }

        const existing = await registryVersion(entry.name, entry.version);
        if (existing === null) {
          if (firstPublication && firstPublishToken === '') {
            problems.push(
              `${key}: ${entry.name} is not on npm, so no trusted publisher can exist for it, ` +
                'and NPM_FIRST_PUBLISH_TOKEN is not set'
            );
            continue;
          }
          try {
            await npmPublish(tarball, entry, { dryRun: false, firstPublication });
          } catch (error) {
            if (firstPublication) throw error;
            throw new Error(
              `${key}: npm refused the publish through trusted publishing. Check that ` +
                `${entry.name} has a trusted publisher naming this repository, release.yml and ` +
                'the npm-publish environment, with direct publishing allowed, and that a newly ' +
                'created one has not passed its 2 days.',
              { cause: error }
            );
          }
          console.log(`      ${key} uploaded through ${route}`);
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
