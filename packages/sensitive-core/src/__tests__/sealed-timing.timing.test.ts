/**
 * Sealed-value timing analysis
 *
 * Whether `equals()` and `hmac()` on a sealed value take a time that depends
 * on the secret. A sealed value is decrypted before either operation reads it,
 * so the question is whether the decryption, the buffers around it, or the
 * byte comparison that follows add a dependence the unsealed path does not
 * have. Excluded from `pnpm test` for the reason `timing-analysis.timing.test.ts`
 * gives, and built on its method: a sample is a batch of calls, a condition is
 * scored by its fastest batch, and the verdict compares a signal against the
 * spread between conditions that run the identical operation.
 *
 * Two things differ from that file. The order of the conditions is shuffled
 * every round rather than rotated, and every condition also reports its median,
 * its interquartile range and Welch's t on samples trimmed by 10% at each end,
 * which the summary prints beside the noise floor so a reader can see what a t
 * between two identical conditions looks like on the machine that ran it.
 *
 * What is length and what is content are kept apart. A cost that grows with
 * the length of either operand is expected: AES-GCM, the HMAC and the buffer
 * fills each touch every byte. The property that matters is the one asserted:
 * at equal length, the content of the stored value and of the comparand does
 * not show. Length is reported and asserted nowhere.
 *
 * The code path measured, for a sealed receiver (`sensitive-string.ts`):
 * `equals()` takes `#equalsBytes()` whatever the class, which reads the stored
 * value through `#readRawBytes('compare')` and `#open()` into a fresh buffer
 * (`sealing.ts`, `openBox()`), encodes a string comparand with `Buffer.from`,
 * and compares the two through `constantTimeEqualsBytes()` (`compare.ts`): an
 * HMAC of each side under a per-process key, then `timingSafeEqual` over the
 * two 32-byte digests. Both buffers are zeroed in a `finally`. `hmac()`
 * (`hashing.ts`) reads the value as bytes through `readExposedBytes`, digests
 * and zeroes them, and seals the fixed-width digest again because its source
 * was sealed.
 *
 * What it found, over fifteen runs on a WSL2 developer machine (Node 22.23,
 * one-minute load average 1.6 to 3.5). `equals()` on a sealed value is flat
 * in content at equal length: a match, a mismatch at the first byte and one
 * at the last, and stored values of every character class, all sit within the
 * noise floor at 16, 64 and 1024 bytes. It is not flat in length: 1024 bytes on either side cost
 * about 1.5us more than 64, and 16, 63, 64 and 65 cannot be told apart.
 * `hmac()` on a sealed value was flat for ASCII content and not in character
 * class while it read the value as a string: decoding a buffer whose first
 * non-ASCII byte comes early leaves the decoder's ASCII fast path for the rest
 * of it, and digesting a string with any non-ASCII character takes the
 * encoder's slow path. At 1024 bytes, two-byte characters throughout cost
 * about 6us more than ASCII, out of about 20us, in every run. Read as bytes,
 * three runs put every class within the noise floor, and the test asserts it
 * for the sealed sets. The unsealed `equals()` and `hmac()` show the
 * encoder's part at 1024 bytes, a few hundred nanoseconds, and are the
 * control.
 */

// Timing diagnostics are intentional output from these statistical tests.
/* eslint-disable no-console */

import { loadavg } from 'node:os';
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import type { RevealContext } from '../index.js';
import { SensitiveString } from '../index.js';
import { resetPolicies, resetSealing } from '../testing.js';

/**
 * Collected once per round, so a full collection lands between samples rather
 * than inside one. The derivation `hmac()` builds per call makes garbage at a
 * rate the comparison does not, and leaving collection to chance would put it
 * in whichever condition happened to be running.
 */
const HAS_GC = typeof global.gc === 'function';

/** Rounds per measurement. Each condition gets one timed batch per round. */
const ROUNDS = 80;

/** Untimed rounds first, so every condition has been compiled before timing. */
const WARMUP_ROUNDS = 5;

/**
 * Same limits as `timing-analysis.timing.test.ts`, for the same reasons: a
 * signal under six times the spread between identical conditions is noise, and
 * a noise floor above a tenth of the per-call cost supports no conclusion.
 */
const SIGNAL_TO_NOISE_LIMIT = 6;
const MAX_USABLE_NOISE = 0.1;

/**
 * The smallest noise floor a verdict uses, as a fraction of the per-call cost.
 * Four identical conditions sometimes agree by luck: over sixteen calibration
 * runs their spread went as low as 0.4% of the per-call cost while it was 3
 * to 5% in a typical run, and in one run 0.9% made an unsealed set with no
 * signal read as seven times its noise, which failed it. A judged content
 * signal reached 11% of the per-call cost at most, in a run whose medians were
 * half again their usual, against this floor's limit of 18%. The one real
 * dependence found here, `hmac()` on a sealed value of two-byte characters at
 * 1024 bytes, measured 25 to 42%, and a string read added to the sealed
 * `equals()` path would put the same decoder and encoder in it.
 */
const MIN_NOISE_FRACTION = 0.03;

/** In bytes, which are also characters: the operands at these lengths are ASCII. */
const LENGTHS = [16, 64, 1024] as const;

const CTX: RevealContext = { name: 'sealed-timing', reason: 'timing analysis' };

/**
 * A 32-byte HMAC key. Its length is above the floor `hmac()` applies, and its
 * content is irrelevant to the measurement.
 */
const HMAC_KEY = 'k'.repeat(32);

/** Every result is folded in, so no loop being measured is dead code. */
let sink = 0;

type Construction = 'plain' | 'sealed' | 'from-bytes';
const CONSTRUCTIONS: readonly Construction[] = ['plain', 'sealed', 'from-bytes'];

interface Condition {
  readonly name: string;
  readonly run: () => number;
}

interface Stats {
  readonly min: number;
  readonly median: number;
  readonly iqr: number;
  readonly trimmed: readonly number[];
}

interface Load {
  readonly before: readonly number[];
  readonly after: readonly number[];
}

/**
 * A credential built the way a condition says, from a string the caller owns.
 * `fromBuffer` zeroes its argument, so it gets a buffer of its own.
 */
function credential(value: string, how: Construction): SensitiveString<'credential'> {
  if (how === 'from-bytes') {
    return SensitiveString.fromBuffer(Buffer.from(value, 'utf8'), 'credential');
  }

  return new SensitiveString(value, 'credential', undefined, { sealed: how !== 'plain' });
}

/**
 * A fresh string of the same content, so two conditions never share one string
 * object and a comparison of a value with itself cannot take a shortcut.
 */
function copyOf(value: string): string {
  return Buffer.from(value, 'utf8').toString('utf8');
}

/** The value with one ASCII character replaced, at an index. */
function differingAt(value: string, index: number): string {
  const replacement = value[index] === 'x' ? 'y' : 'x';
  return value.slice(0, index) + replacement + value.slice(index + 1);
}

/** Printable ASCII that is not all one character, deterministic per length. */
function asciiSecret(length: number): string {
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += String.fromCharCode(0x41 + ((i * 7 + 3) % 26));
  }
  return out;
}

/**
 * Stored contents of exactly `length` UTF-8 bytes: ASCII three more times as
 * the noise floor, one repeated character, a two-byte character first or last,
 * nothing but two-byte characters, and nothing but three-byte ones. The two
 * ASCII-only cases bound the ones that are not. `length` is a multiple of two
 * and one more than a multiple of three.
 */
function contentsAt(length: number): [string, string][] {
  const ascii = asciiSecret(length);
  return [
    ['ascii', ascii],
    ['ascii-1', copyOf(ascii)],
    ['ascii-2', copyOf(ascii)],
    ['ascii-3', copyOf(ascii)],
    ['same-char', 'a'.repeat(length)],
    ['two-byte-first', '\u00e9' + asciiSecret(length - 2)],
    ['two-byte-last', asciiSecret(length - 2) + '\u00e9'],
    ['all-two-byte', '\u00e9'.repeat(length / 2)],
    ['all-three-byte', '\u20ac'.repeat(Math.floor(length / 3)) + 'x'],
  ];
}

const CLASS_VARYING = [
  'ascii',
  'same-char',
  'two-byte-first',
  'two-byte-last',
  'all-two-byte',
  'all-three-byte',
];
const CLASS_IDENTICAL = ['ascii', 'ascii-1', 'ascii-2', 'ascii-3'];

function shuffled<T>(items: readonly T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    const a = out[i];
    const b = out[j];
    if (a !== undefined && b !== undefined) {
      out[i] = b;
      out[j] = a;
    }
  }
  return out;
}

function sorted(values: readonly number[]): number[] {
  return [...values].sort((a, b) => a - b);
}

function quantile(ordered: readonly number[], q: number): number {
  const at = (ordered.length - 1) * q;
  const low = ordered[Math.floor(at)] ?? Number.NaN;
  const high = ordered[Math.ceil(at)] ?? Number.NaN;
  return low + (high - low) * (at - Math.floor(at));
}

function summarize(times: readonly number[]): Stats {
  const ordered = sorted(times);
  const cut = Math.floor(ordered.length * 0.1);
  return {
    min: ordered[0] ?? Number.NaN,
    median: quantile(ordered, 0.5),
    iqr: quantile(ordered, 0.75) - quantile(ordered, 0.25),
    trimmed: ordered.slice(cut, ordered.length - cut),
  };
}

function mean(values: readonly number[]): number {
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function variance(values: readonly number[]): number {
  const m = mean(values);
  return values.reduce((sum, value) => sum + (value - m) ** 2, 0) / (values.length - 1);
}

/** Welch's t between two trimmed samples. Positive when `a` is slower. */
function welch(a: Stats, b: Stats): number {
  const se = Math.sqrt(
    variance(a.trimmed) / a.trimmed.length + variance(b.trimmed) / b.trimmed.length
  );
  return (mean(a.trimmed) - mean(b.trimmed)) / se;
}

function spread(values: readonly number[]): number {
  return Math.max(...values) - Math.min(...values);
}

/**
 * Time every condition once per round, in a new random order each round, and
 * return its per-call cost in nanoseconds for every round.
 */
function measure(conditions: readonly Condition[], batch: number): Map<string, Stats> {
  const times = new Map<string, number[]>(conditions.map((c) => [c.name, []]));

  for (let round = 0; round < WARMUP_ROUNDS; round += 1) {
    for (const condition of shuffled(conditions)) {
      for (let i = 0; i < batch; i += 1) {
        sink ^= condition.run();
      }
    }
  }

  for (let round = 0; round < ROUNDS; round += 1) {
    global.gc?.();

    for (const condition of shuffled(conditions)) {
      const start = process.hrtime.bigint();
      for (let i = 0; i < batch; i += 1) {
        sink ^= condition.run();
      }
      const end = process.hrtime.bigint();
      times.get(condition.name)?.push(Number(end - start) / batch);
    }
  }

  return new Map([...times].map(([name, values]) => [name, summarize(values)]));
}

function at(results: Map<string, Stats>, name: string): Stats {
  const stats = results.get(name);
  if (stats === undefined) {
    throw new Error(`no condition named ${name}`);
  }
  return stats;
}

function loadNow(): number[] {
  return loadavg().map((value) => Math.round(value * 100) / 100);
}

function printTable(
  title: string,
  results: Map<string, Stats>,
  names: readonly string[],
  reference: string,
  load: Load
): void {
  const ref = at(results, reference);
  console.log(`${title} (ns per call; t is Welch on 10%-trimmed samples against ${reference})`);
  console.log(`  load average before ${load.before.join(' ')}, after ${load.after.join(' ')}`);
  console.log(
    `  ${'condition'.padEnd(34)}${'min'.padStart(10)}${'median'.padStart(10)}` +
      `${'IQR'.padStart(9)}${'t'.padStart(8)}`
  );
  for (const name of names) {
    const stats = at(results, name);
    const t = name === reference ? '' : welch(stats, ref).toFixed(1);
    console.log(
      `  ${name.padEnd(34)}${stats.min.toFixed(0).padStart(10)}` +
        `${stats.median.toFixed(0).padStart(10)}${stats.iqr.toFixed(0).padStart(9)}` +
        `${t.padStart(8)}`
    );
  }
}

interface Verdict {
  readonly set: string;
  readonly signal: number;
  readonly noise: number;
  /** The noise, raised to {@link MIN_NOISE_FRACTION} of the per-call cost. */
  readonly floor: number;
  readonly perCall: number;
  readonly usable: boolean;
}

/**
 * The method of `timing-analysis.timing.test.ts` for one set: the spread of the
 * fastest batches across the conditions that differ in content, against the
 * spread across conditions that are the same operation on the same content.
 */
function verdict(
  set: string,
  results: Map<string, Stats>,
  varying: readonly string[],
  identical: readonly string[]
): Verdict {
  const mins = (names: readonly string[]): number[] => names.map((n) => at(results, n).min);
  const signal = spread(mins(varying));
  const noise = spread(mins(identical));
  const perCall = Math.min(...mins(varying));
  return {
    set,
    signal,
    noise,
    floor: Math.max(noise, perCall * MIN_NOISE_FRACTION),
    perCall,
    usable: noise / perCall <= MAX_USABLE_NOISE,
  };
}

function printVerdicts(verdicts: readonly Verdict[]): void {
  console.log(
    '  content verdicts (fastest batch; signal and noise in ns, ratio against the floored noise):'
  );
  for (const v of verdicts) {
    const ratio = v.signal / v.floor;
    console.log(
      `    ${v.set.padEnd(24)} signal ${v.signal.toFixed(0).padStart(6)}` +
        `  noise ${v.noise.toFixed(0).padStart(6)} (${((v.noise / v.perCall) * 100).toFixed(1)}%)` +
        `  ratio ${ratio.toFixed(2)} (signal ${((v.signal / v.perCall) * 100).toFixed(1)}%)` +
        (v.usable ? '' : '  UNUSABLE')
    );
  }
}

/**
 * Fail a set whose content signal exceeds its floored noise by the limit, and
 * skip the test rather than pass it when any set's noise floor is too large to
 * conclude from.
 */
function judge(verdicts: readonly Verdict[], skip: () => void): void {
  const unusable = verdicts.filter((v) => !v.usable);
  if (unusable.length > 0) {
    console.log(
      `  SKIPPED: the noise floor of ${unusable.map((v) => v.set).join(', ')} is above ` +
        `${MAX_USABLE_NOISE * 100}% of the per-call cost`
    );
    skip();
    return;
  }

  for (const v of verdicts) {
    expect(v.signal, v.set).toBeLessThanOrEqual(v.floor * SIGNAL_TO_NOISE_LIMIT);
  }
}

describe.skipIf(!HAS_GC)('sealed-value timing analysis', () => {
  beforeEach(() => {
    resetPolicies();
    resetSealing();
  });

  afterAll(() => {
    resetSealing();
    // Every comparison and digest was folded into the sink; reading it is the
    // other half of keeping the measured loops alive.
    expect(Number.isInteger(sink)).toBe(true);
  });

  it('equals(): the comparand content shows no timing at equal length, sealed or not', (ctx) => {
    // Per length and construction: a matching comparand, one differing at the
    // first byte and one at the last, and three more identical to the first
    // mismatch, whose spread is the noise floor.
    const conditions: Condition[] = [];
    const sets: { name: string; varying: string[]; identical: string[] }[] = [];

    for (const length of LENGTHS) {
      const secret = asciiSecret(length);
      const early = differingAt(secret, 0);
      const late = differingAt(secret, length - 1);

      for (const how of CONSTRUCTIONS) {
        const stored = credential(secret, how);
        const set = `${how}/${length}`;
        const comparands: [string, string][] = [
          ['match', copyOf(secret)],
          ['early', early],
          ['late', late],
          ['same-1', copyOf(early)],
          ['same-2', copyOf(early)],
          ['same-3', copyOf(early)],
        ];
        for (const [kind, comparand] of comparands) {
          conditions.push({
            name: `${set} ${kind}`,
            run: () => (stored.equals(comparand, CTX) ? 1 : 0),
          });
        }
        sets.push({
          name: set,
          varying: ['match', 'early', 'late'].map((k) => `${set} ${k}`),
          identical: ['early', 'same-1', 'same-2', 'same-3'].map((k) => `${set} ${k}`),
        });
      }
    }

    const before = loadNow();
    const results = measure(conditions, 100);
    const load = { before, after: loadNow() };

    printTable(
      'equals(), comparand content at equal length',
      results,
      conditions.map((c) => c.name),
      'plain/16 early',
      load
    );
    const verdicts = sets.map((s) => verdict(s.name, results, s.varying, s.identical));
    printVerdicts(verdicts);
    judge(verdicts, () => ctx.skip());
  });

  it('equals(): the stored content shows no timing at equal byte length when sealed', (ctx) => {
    // One ASCII comparand, against stored values of equal byte length that
    // differ in character class and in where the first non-ASCII byte sits.
    // UTF-8 encoding and decoding both take a fast path for ASCII and leave it
    // at the first byte that is not, so a stored value that reaches either as
    // a string pays by its content. The sealed path should never have the
    // stored value as a string. The unsealed path encodes it inside the HMAC,
    // and is reported as the control rather than judged.
    const conditions: Condition[] = [];
    const sets: { name: string; varying: string[]; identical: string[] }[] = [];

    for (const length of [64, 1024]) {
      const comparand = 'x'.repeat(length);
      for (const how of CONSTRUCTIONS) {
        const set = `${how}/${length}`;
        for (const [kind, content] of contentsAt(length)) {
          const stored = credential(content, how);
          conditions.push({
            name: `${set} ${kind}`,
            run: () => (stored.equals(comparand, CTX) ? 1 : 0),
          });
        }
        sets.push({
          name: set,
          varying: CLASS_VARYING.map((k) => `${set} ${k}`),
          identical: CLASS_IDENTICAL.map((k) => `${set} ${k}`),
        });
      }
    }

    const before = loadNow();
    const results = measure(conditions, 100);
    const load = { before, after: loadNow() };

    for (const set of sets) {
      printTable(
        `equals(), stored character class, ${set.name}`,
        results,
        conditions.map((c) => c.name).filter((n) => n.startsWith(`${set.name} `)),
        `${set.name} ascii`,
        load
      );
    }
    const verdicts = sets.map((s) => verdict(s.name, results, s.varying, s.identical));
    printVerdicts(verdicts);
    judge(
      verdicts.filter((v) => !v.set.startsWith('plain/')),
      () => ctx.skip()
    );
  });

  it('equals(): reports the length dependence of either operand', () => {
    // No assertion. A cost that grows with length is expected of every step on
    // this path, and how large it reads depends on the machine.
    const fixed = asciiSecret(64);
    const conditions: Condition[] = [];

    for (const how of CONSTRUCTIONS) {
      for (const length of [16, 63, 64, 65, 1024]) {
        const stored = credential(asciiSecret(length), how);
        const comparand = differingAt(fixed, 0);
        conditions.push({
          name: `${how} stored ${length}, comparand 64`,
          run: () => (stored.equals(comparand, CTX) ? 1 : 0),
        });
      }
      const stored = credential(fixed, how);
      for (const length of [16, 63, 65, 1024]) {
        const comparand = 'x'.repeat(length);
        conditions.push({
          name: `${how} stored 64, comparand ${length}`,
          run: () => (stored.equals(comparand, CTX) ? 1 : 0),
        });
      }
    }

    const before = loadNow();
    const results = measure(conditions, 100);
    const load = { before, after: loadNow() };

    for (const how of CONSTRUCTIONS) {
      printTable(
        `equals(), ${how}, length of either operand`,
        results,
        conditions.map((c) => c.name).filter((n) => n.startsWith(`${how} `)),
        `${how} stored 64, comparand 64`,
        load
      );
    }
  });

  it('hmac(): the stored content shows no timing at equal length, sealed or not', (ctx) => {
    // Per length and construction: a stored value, one differing at its first
    // byte and one at its last, and three more of identical content as the
    // noise floor. The digest is always 32 bytes, so the derivation that seals
    // it again costs the same for every condition.
    const conditions: Condition[] = [];
    const sets: { name: string; varying: string[]; identical: string[] }[] = [];

    for (const length of LENGTHS) {
      const secret = asciiSecret(length);
      for (const how of CONSTRUCTIONS) {
        const set = `${how}/${length}`;
        const stored: [string, SensitiveString<'credential'>][] = [
          ['base', credential(secret, how)],
          ['first-differs', credential(differingAt(secret, 0), how)],
          ['last-differs', credential(differingAt(secret, length - 1), how)],
          ['same-1', credential(copyOf(secret), how)],
          ['same-2', credential(copyOf(secret), how)],
          ['same-3', credential(copyOf(secret), how)],
        ];
        for (const [kind, value] of stored) {
          conditions.push({
            name: `${set} ${kind}`,
            run: () => value.hmac('sha256', HMAC_KEY, {}, CTX).length & 1,
          });
        }
        sets.push({
          name: set,
          varying: ['base', 'first-differs', 'last-differs'].map((k) => `${set} ${k}`),
          identical: ['base', 'same-1', 'same-2', 'same-3'].map((k) => `${set} ${k}`),
        });
      }
    }

    const before = loadNow();
    const results = measure(conditions, 50);
    const load = { before, after: loadNow() };

    printTable(
      'hmac(), stored content at equal length',
      results,
      conditions.map((c) => c.name),
      'plain/16 base',
      load
    );
    const verdicts = sets.map((s) => verdict(s.name, results, s.varying, s.identical));
    printVerdicts(verdicts);
    judge(verdicts, () => ctx.skip());
  });

  it('hmac(): the stored character class shows no timing at equal byte length when sealed', (ctx) => {
    // `hmac()` read the value as a string until this measured it: a sealed
    // value was decoded from UTF-8 on every call and the digest encoded it
    // again, both slower for non-ASCII bytes and more so the earlier the first
    // sits, about 6us of 20us at 1024 bytes of two-byte characters. It reads
    // bytes now, and the sealed sets are judged as `equals()`'s are. The
    // unsealed digest still encodes the stored string and is the control.
    const conditions: Condition[] = [];
    const sets: { name: string; varying: string[]; identical: string[] }[] = [];

    for (const length of [64, 1024]) {
      for (const how of CONSTRUCTIONS) {
        const set = `${how}/${length}`;
        for (const [kind, content] of contentsAt(length)) {
          const value = credential(content, how);
          conditions.push({
            name: `${set} ${kind}`,
            run: () => value.hmac('sha256', HMAC_KEY, {}, CTX).length & 1,
          });
        }
        sets.push({
          name: set,
          varying: CLASS_VARYING.map((k) => `${set} ${k}`),
          identical: CLASS_IDENTICAL.map((k) => `${set} ${k}`),
        });
      }
    }

    const before = loadNow();
    const results = measure(conditions, 50);
    const load = { before, after: loadNow() };

    for (const set of sets) {
      printTable(
        `hmac(), stored character class, ${set.name}`,
        results,
        conditions.map((c) => c.name).filter((n) => n.startsWith(`${set.name} `)),
        `${set.name} ascii`,
        load
      );
    }
    const verdicts = sets.map((s) => verdict(s.name, results, s.varying, s.identical));
    printVerdicts(verdicts);
    judge(
      verdicts.filter((v) => !v.set.startsWith('plain/')),
      () => ctx.skip()
    );
  });
});
