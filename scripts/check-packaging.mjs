#!/usr/bin/env node
/**
 * Verify that every workspace package can actually be loaded the way a
 * consumer loads it.
 *
 * The unit suite imports modules by relative path, which never touches a
 * package manifest. That gap let every package in this repository ship an
 * `exports` map whose `require` condition named a `dist/index.cjs` that `tsc`
 * does not emit: `require()` of any package failed, and so did importing a
 * package that reaches another through a dependency, because the compiled
 * output is CommonJS and its internal `require` fails the same way.
 *
 * Three checks per package:
 *
 * 1. Every path named by `main`, `module`, `types`, `typesVersions`, or a leaf
 *    of `exports` exists on disk, and falls inside the `files` allowlist so it
 *    survives packing.
 * 2. Every subpath of `exports` with a `types` condition has the same file in
 *    `typesVersions`. TypeScript's node10 resolution, the default of a project
 *    that sets only `"module": "commonjs"`, ignores `exports`, so without the
 *    map every `.d.ts` that imports a subpath fails to resolve and, under
 *    `skipLibCheck`, silently becomes `any`. Core's declarations import
 *    lite's subpaths, so a consumer of core is the one who hits it.
 * 3. The package loads by its own name and by every subpath of its `exports`,
 *    once through `require` and once through `import`. Node resolves a
 *    package's own name from inside it when the manifest has an `exports`
 *    field, so this exercises the real map with no linking or publishing.
 *
 * Run it after `pnpm build`. Node built-ins only, like the packages it checks.
 */
import { execFile } from 'node:child_process';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

const repoRoot = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
const packagesDir = path.join(repoRoot, 'packages');

/** Every `./`-relative path a manifest field names, with where it was found. */
function collectReferences(value, trail, found = []) {
  if (typeof value === 'string') {
    if (value.startsWith('./')) {
      found.push({ target: value, field: trail });
    }
    return found;
  }

  if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      collectReferences(child, `${trail}.${key}`, found);
    }
  }

  return found;
}

async function isFile(absolute) {
  try {
    return (await stat(absolute)).isFile();
  } catch {
    return false;
  }
}

/**
 * Whether a packed tarball would contain the path.
 *
 * A manifest with no `files` publishes everything, so only an explicit
 * allowlist can exclude something a manifest also points at.
 */
function isPacked(target, files) {
  if (!Array.isArray(files)) {
    return true;
  }

  const [head] = target.replace(/^\.\//, '').split('/');

  return files.some((entry) => entry.replace(/^\.\//, '').split('/')[0] === head);
}

async function loadsByName(dir, name, mode) {
  const source =
    mode === 'require'
      ? `require(${JSON.stringify(name)})`
      : `await import(${JSON.stringify(name)})`;
  const args = mode === 'require' ? ['-e', source] : ['--input-type=module', '-e', source];

  try {
    await execFileAsync(process.execPath, args, { cwd: dir });
    return null;
  } catch (error) {
    return firstErrorLine(String(error.stderr ?? error.message));
  }
}

/**
 * The line naming the error, skipping the source excerpt Node prints above it.
 * That excerpt contains the word "Error" too, so matching on the word alone
 * reports the throw site rather than what went wrong.
 */
function firstErrorLine(stderr) {
  const lines = stderr.split('\n').map((line) => line.trim());
  const named = lines.find((line) => /^(?:[A-Za-z]+ )?[A-Za-z]*Error(?: \[[^\]]+\])?:/.test(line));

  return named ?? lines.find((line) => line.length > 0) ?? 'failed';
}

/**
 * Every name the package can be loaded by: its own, and each subpath its
 * `exports` map opens, such as `@platform-sec/sensitive-string-lite/ttl`. A
 * pattern subpath names no one module, so it is not loaded.
 */
function specifiersOf(manifest) {
  const { exports } = manifest;
  const subpaths =
    exports !== null && typeof exports === 'object' && !Array.isArray(exports)
      ? Object.keys(exports).filter((key) => key.startsWith('./') && !key.includes('*'))
      : [];

  return [manifest.name, ...subpaths.map((key) => `${manifest.name}${key.slice(1)}`)];
}

/**
 * Packages whose subpaths have no `typesVersions` entry yet, so a consumer
 * under node10 resolution cannot name their subpaths. One reaches further:
 * vault's declarations import `@platform-sec/sensitive-string-secrets/write`,
 * so a node10 consumer of vault loses that type too. Remove a name when its
 * manifest gains the map; a package not listed here fails the check.
 */
const TYPES_VERSIONS_PENDING = new Set([
  '@platform-sec/sensitive-string-drizzle',
  '@platform-sec/sensitive-string-env',
  '@platform-sec/sensitive-string-http',
  '@platform-sec/sensitive-string-scrub',
  '@platform-sec/sensitive-string-secrets',
  '@platform-sec/sensitive-string-sops',
  '@platform-sec/sensitive-string-testing',
]);

/**
 * Every subpath whose `exports` entry declares `types` and whose
 * `typesVersions['*']` entry does not name exactly that file. A wildcard key
 * would also remap the root's `types`, so the map is checked key by key.
 */
function typesVersionsProblems(manifest) {
  const { exports } = manifest;
  if (
    exports === null ||
    typeof exports !== 'object' ||
    Array.isArray(exports) ||
    (TYPES_VERSIONS_PENDING.has(manifest.name) && manifest.typesVersions === undefined)
  ) {
    return [];
  }

  const mapped = manifest.typesVersions?.['*'] ?? {};
  const problems = [];

  for (const [key, target] of Object.entries(exports)) {
    if (!key.startsWith('./') || key.includes('*') || typeof target?.types !== 'string') {
      continue;
    }

    const subpath = key.slice(2);
    const listed = mapped[subpath];
    if (!Array.isArray(listed) || listed.length !== 1 || listed[0] !== target.types) {
      problems.push(
        `typesVersions['*']['${subpath}'] must be ["${target.types}"], as exports['${key}'].types ` +
          'is, or node10 resolution cannot find the subpath'
      );
    }
  }

  for (const subpath of Object.keys(mapped)) {
    if (!Object.hasOwn(exports, `./${subpath}`)) {
      problems.push(`typesVersions['*']['${subpath}'] maps a subpath exports does not open`);
    }
  }

  return problems;
}

async function checkPackage(dir) {
  const manifest = JSON.parse(await readFile(path.join(dir, 'package.json'), 'utf8'));
  const problems = [];

  const references = [
    ...collectReferences(manifest.main, 'main'),
    ...collectReferences(manifest.module, 'module'),
    ...collectReferences(manifest.types, 'types'),
    ...collectReferences(manifest.typesVersions, 'typesVersions'),
    ...collectReferences(manifest.exports, 'exports'),
  ];

  problems.push(...typesVersionsProblems(manifest));

  for (const { target, field } of references) {
    if (!(await isFile(path.join(dir, target)))) {
      problems.push(`${field} names ${target}, which the build does not produce`);
      continue;
    }

    if (!isPacked(target, manifest.files)) {
      problems.push(`${field} names ${target}, which "files" leaves out of the tarball`);
    }
  }

  // Only worth loading once the manifest points at files that exist.
  if (problems.length === 0) {
    for (const specifier of specifiersOf(manifest)) {
      for (const mode of ['require', 'import']) {
        const failure = await loadsByName(dir, specifier, mode);
        if (failure !== null) {
          problems.push(`${mode}('${specifier}') failed: ${failure}`);
        }
      }
    }
  }

  return { name: manifest.name, problems };
}

async function main() {
  const entries = await readdir(packagesDir, { withFileTypes: true });
  const directories = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(packagesDir, entry.name));

  const results = [];
  for (const dir of directories) {
    results.push(await checkPackage(dir));
  }

  let failed = false;
  for (const { name, problems } of results) {
    if (problems.length === 0) {
      console.log(`ok    ${name}`);
      continue;
    }

    failed = true;
    console.log(`FAIL  ${name}`);
    for (const problem of problems) {
      console.log(`        ${problem}`);
    }
  }

  if (failed) {
    console.log('\nRun `pnpm build` first if this is a fresh checkout.');
    process.exitCode = 1;
  }
}

await main();
