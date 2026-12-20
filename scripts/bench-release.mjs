#!/usr/bin/env node
/**
 * `SensitiveString` against a published release of core, one operation per
 * process, with a ceiling on how much slower each operation may be.
 *
 * Run before a release of core, after `pnpm build`:
 *
 *   pnpm bench:release                 # against 0.6.1, the last release before lite
 *   pnpm bench:release --baseline 0.7.0 --rounds 9
 *
 * The baseline is the tarball npm serves for that version, fetched once with
 * `npm pack` into `node_modules/.cache/bench-release/`, so what is measured is
 * what users have installed rather than a rebuild of a tag. The current side is
 * the workspace's built `packages/sensitive-core/dist`, which loads lite's
 * `dist` as an installed consumer would.
 *
 * Each measurement is a fresh `node` process running one operation, so neither
 * side's JIT state, heap or process-global registries reach the other, and the
 * two copies never meet (they would share `Symbol.for` state, and the current
 * one's copy brand would meet a class it does not know). Rounds alternate
 * baseline and current, and the median of each side is compared, since a
 * laptop's frequency scaling moves a single run by more than most regressions.
 *
 * Like `pnpm bench` and the timing analysis, this gates nothing in CI: a wall
 * clock describes the machine as much as the code. It exits non-zero when a
 * ratio is over its ceiling, so a release run sees it, and the figures it prints
 * are what goes in the release notes.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CURRENT = path.join(ROOT, 'packages/sensitive-core');

/**
 * How many times slower than the baseline each operation may be, as a median
 * over the rounds. Set on 2026-12-11 against 0.6.1, at about 1.3 times what
 * nine rounds measured on one laptop after two performance passes, one over
 * the guards and one over the derivations, the wire, the state readers, the
 * walkers and the bulk wrappers (RELEASING.md has the figures), so a run fails
 * on a regression and not on noise. An operation at or under 0.6.1's cost has
 * 1.25 or 1.35. The constrained construction, reveal and wire have the cost
 * of guards as objects, which 0.6.1 kept inline as fields of the value.
 *
 * The construction with options was raised from 3.35 to 5.0 on 2026-12-13:
 * the option check (every key of the options object, refused if no reader
 * takes it) and the reads of permissions as the caller's own fields cost it
 * about half as much again as on 2026-12-11. A run on a quiet machine
 * measured 3.95, and 5.0 is about 1.3 times that, as the others are set.
 *
 * `checkClassifiedFieldsWrapped` is the one ceiling under 1: the check stopped
 * classifying leaves that are not strings, which made it about four times as
 * fast as 0.6.1 over a wrapped payload, and a run that finds it back at parity
 * has lost that.
 */
export const CEILINGS = {
  'construct, no options': 1.35,
  'construct, ttl and budget': 5.0,
  reveal: 1.25,
  'reveal, ttl and budget': 2.0,
  'equals, credential': 1.25,
  'substring x5': 1.75,
  serialize: 1.5,
  deserialize: 1.7,
  'wrapSensitiveByPath, 1,000 fields': 1.25,
  'concat, two values': 1.9,
  'template tag, two values': 1.55,
  'serialize, ttl': 3.5,
  'deserialize, ttl': 2.75,
  'isExpired, ttl': 2.0,
  'redactInStructure, 10 rows': 1.25,
  'checkClassifiedFieldsWrapped, 10 rows': 0.5,
  'worker round trip, 3 values': 1.4,
};

const TOKEN = 'tok_' + 'a1B2c3D4e5F6g7H8'.repeat(4);
const CTX = { name: 'bench', reason: 'release comparison' };

/**
 * Each operation: `setup(core)` runs once and returns the function timed. The
 * function returns something derived from its work, which the loop folds into
 * a sink, so the JIT cannot drop it.
 */
const OPERATIONS = {
  'construct, no options': {
    iterations: 1_000_000,
    setup:
      ({ SensitiveString }) =>
      () =>
        new SensitiveString(TOKEN, 'sensitive', 'token').klass,
  },
  'construct, ttl and budget': {
    iterations: 300_000,
    setup:
      ({ SensitiveString }) =>
      () =>
        new SensitiveString(TOKEN, 'sensitive', 'token', { ttl: 3_600_000, maxReveals: 1e9 }).klass,
  },
  reveal: {
    iterations: 5_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token');
      return () => value.reveal(CTX);
    },
  },
  'reveal, ttl and budget': {
    iterations: 2_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token', {
        ttl: 3_600_000,
        maxReveals: 1e9,
      });
      return () => value.reveal(CTX);
    },
  },
  'equals, credential': {
    iterations: 1_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'credential', 'token');
      const guess = TOKEN.slice(0, -1) + 'x';
      return () => value.equals(guess, CTX);
    },
  },
  'substring x5': {
    iterations: 300_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token');
      return () =>
        value
          .substring(1, undefined, CTX)
          .substring(1, undefined, CTX)
          .substring(1, undefined, CTX)
          .substring(1, undefined, CTX)
          .substring(1, undefined, CTX).klass;
    },
  },
  serialize: {
    iterations: 1_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token');
      return () => value.serialize(CTX);
    },
  },
  deserialize: {
    iterations: 500_000,
    setup: ({ SensitiveString }) => {
      const payload = new SensitiveString(TOKEN, 'sensitive', 'token').serialize(CTX);
      return () => SensitiveString.deserialize(payload).klass;
    },
  },
  'wrapSensitiveByPath, 1,000 fields': {
    iterations: 1_000,
    setup: ({ wrapSensitiveByPath }) => {
      const payload = {};
      const fields = {};

      for (let index = 0; index < 1_000; index++) {
        payload[`field_${index}`] = `${TOKEN}_${index}`;
        fields[`field_${index}`] = 'sensitive';
      }

      return () => wrapSensitiveByPath(payload, fields);
    },
  },
  'concat, two values': {
    iterations: 1_000_000,
    setup: ({ SensitiveString }) => {
      const user = new SensitiveString('user', 'sensitive', 'user');
      const password = new SensitiveString(TOKEN, 'credential', 'password');
      return () => user.concat(password, CTX).klass;
    },
  },
  'template tag, two values': {
    iterations: 500_000,
    setup: ({ SensitiveString, st }) => {
      const user = new SensitiveString('user', 'sensitive', 'user');
      const password = new SensitiveString(TOKEN, 'credential', 'password');
      return () => st`postgres://${user}:${password}@db:5432/app`.klass;
    },
  },
  'serialize, ttl': {
    iterations: 1_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token', { ttl: 3_600_000 });
      return () => value.serialize(CTX);
    },
  },
  'deserialize, ttl': {
    iterations: 300_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token', { ttl: 3_600_000 });
      // Through JSON, as a payload arrives: the deadline is a string to parse.
      const payload = JSON.parse(JSON.stringify(value.serialize(CTX)));
      return () => SensitiveString.deserialize(payload).klass;
    },
  },
  'isExpired, ttl': {
    iterations: 3_000_000,
    setup: ({ SensitiveString }) => {
      const value = new SensitiveString(TOKEN, 'sensitive', 'token', { ttl: 3_600_000 });
      return () => (value.isExpired() ? 1 : 2);
    },
  },
  'redactInStructure, 10 rows': {
    iterations: 50_000,
    setup: ({ SensitiveString, redactInStructure }) => {
      const payload = rows(
        (index) => new SensitiveString(`user${index}@example.com`, 'sensitive', 'email'),
        (index) => new SensitiveString(TOKEN + index, 'credential', 'token')
      );
      return () => redactInStructure(payload);
    },
  },
  'checkClassifiedFieldsWrapped, 10 rows': {
    iterations: 20_000,
    setup: ({ wrapSensitiveByClassification, checkClassifiedFieldsWrapped }) => {
      const spec = {
        fields: { requestId: 'plain' },
        rules: [{ pattern: /token|email/, klass: 'credential' }],
        fallback: 'sensitive',
      };
      const payload = wrapSensitiveByClassification(
        rows(
          (index) => `user${index}@example.com`,
          (index) => TOKEN + index
        ),
        spec
      );
      return () => checkClassifiedFieldsWrapped(payload, spec).allWrapped;
    },
  },
  'worker round trip, 3 values': {
    iterations: 100_000,
    setup: ({ SensitiveString, toWorkerPayload, fromWorkerPayload }) => {
      const values = {
        token: new SensitiveString(TOKEN, 'credential', 'token'),
        user: new SensitiveString('user', 'sensitive', 'user'),
        note: new SensitiveString('note', 'sensitive'),
      };
      return () => fromWorkerPayload(toWorkerPayload(values, { context: CTX })).values.token.klass;
    },
  },
};

/** A response-shaped payload: ten rows, two protected leaves in each. */
function rows(email, token) {
  const list = [];

  for (let index = 0; index < 10; index++) {
    list.push({
      id: index,
      name: `user_${index}`,
      active: true,
      email: email(index),
      profile: { city: 'Berlin', tags: ['a', 'b', 'c'], token: token(index) },
    });
  }

  return { requestId: 'req_123', count: 10, rows: list, meta: { page: 1 } };
}

/** Run one operation in this process and print nanoseconds per call. */
function measure(packageDir, name) {
  const load = createRequire(path.join(packageDir, 'package.json'));
  // A release whose root is not the whole API has the rest on subpaths, each a
  // file in dist/entry; an older one has none, and its root holds every name.
  const entries = path.join(packageDir, 'dist/entry');
  const core = Object.assign(
    {},
    load('./dist/index.js'),
    ...(existsSync(entries)
      ? readdirSync(entries)
          .filter((file) => file.endsWith('.js'))
          .map((file) => load(`./dist/entry/${file}`))
      : [])
  );
  const operation = OPERATIONS[name];

  if (operation === undefined) {
    throw new Error(`unknown operation '${name}'`);
  }

  const run = operation.setup(core);
  const { iterations } = operation;
  let sink = 0;

  // Warm up for a fifth of the timed run, so the timed loop is optimized code.
  for (let index = 0; index < iterations / 5; index++) {
    sink += run() === undefined ? 0 : 1;
  }

  const start = process.hrtime.bigint();

  for (let index = 0; index < iterations; index++) {
    sink += run() === undefined ? 0 : 1;
  }

  const elapsed = Number(process.hrtime.bigint() - start);

  if (sink === 0) {
    throw new Error(`${name} returned nothing`);
  }

  process.stdout.write(`${elapsed / iterations}\n`);
}

/** The baseline's unpacked directory, fetched with `npm pack` on first use. */
function baselineDir(version) {
  const cache = path.join(ROOT, 'node_modules/.cache/bench-release', version);
  const unpacked = path.join(cache, 'package');

  if (existsSync(path.join(unpacked, 'dist/index.js'))) {
    return unpacked;
  }

  mkdirSync(cache, { recursive: true });
  execFileSync(
    'npm',
    ['pack', `@platform-sec/sensitive-string-core@${version}`, '--pack-destination', cache],
    { stdio: ['ignore', 'ignore', 'inherit'] }
  );

  const tarball = readdirSync(cache).find((file) => file.endsWith('.tgz'));

  if (tarball === undefined) {
    throw new Error(`npm pack left no tarball in ${cache}`);
  }

  execFileSync('tar', ['-xzf', path.join(cache, tarball), '-C', cache]);
  return unpacked;
}

function median(values) {
  const sorted = [...values].sort((left, right) => left - right);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

function runOnce(packageDir, name) {
  const result = spawnSync(
    process.execPath,
    [fileURLToPath(import.meta.url), '--measure', packageDir, name],
    { encoding: 'utf8' }
  );

  if (result.status !== 0) {
    throw new Error(`${name} failed in ${packageDir}:\n${result.stderr}`);
  }

  return Number(result.stdout.trim());
}

function option(args, name, fallback) {
  const at = args.indexOf(name);
  return at < 0 ? fallback : args[at + 1];
}

function compare(args) {
  const version = option(args, '--baseline', '0.6.1');
  const rounds = Number(option(args, '--rounds', '7'));

  if (!existsSync(path.join(CURRENT, 'dist/index.js'))) {
    throw new Error('packages/sensitive-core/dist is missing: run pnpm build first');
  }

  const baseline = baselineDir(version);
  const rows = [];

  for (const name of Object.keys(OPERATIONS)) {
    const before = [];
    const after = [];

    for (let round = 0; round < rounds; round++) {
      before.push(runOnce(baseline, name));
      after.push(runOnce(CURRENT, name));
    }

    const ratio = median(after) / median(before);
    const ceiling = CEILINGS[name];
    rows.push({ name, before: median(before), after: median(after), ratio, ceiling });
    process.stderr.write('.');
  }

  process.stderr.write('\n');

  const width = Math.max(...rows.map(({ name }) => name.length));
  console.log(
    `${'operation'.padEnd(width)}  ${version.padStart(10)}  ${'current'.padStart(10)}  ratio  ceiling`
  );

  for (const { name, before, after, ratio, ceiling } of rows) {
    const flag = ratio > ceiling ? '  OVER' : '';
    console.log(
      `${name.padEnd(width)}  ${format(before)}  ${format(after)}  ${ratio.toFixed(2).padStart(5)}  ${ceiling.toFixed(2).padStart(7)}${flag}`
    );
  }

  const over = rows.filter(({ ratio, ceiling }) => ratio > ceiling);

  if (over.length > 0) {
    console.error(`\n${over.length} operation(s) over the ceiling against ${version}`);
    process.exitCode = 1;
  }
}

function format(nanoseconds) {
  const shown =
    nanoseconds >= 10_000
      ? `${(nanoseconds / 1000).toFixed(1)} us`
      : `${nanoseconds.toFixed(1)} ns`;
  return shown.padStart(10);
}

const args = process.argv.slice(2);

if (args[0] === '--measure') {
  measure(args[1], args[2]);
} else if (process.argv[1] === fileURLToPath(import.meta.url)) {
  compare(args);
}
