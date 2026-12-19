/**
 * Time bounds, measured in work rather than in wall-clock time.
 *
 * A timing verdict depends on the machine and must not gate the suite (the
 * `*.timing.test.ts` files exist for that), so these properties count what the
 * code does instead: the characters a classification rule is asked to scan,
 * and whether a revocation pattern the library accepts is one the regex engine
 * can run in linear time. The figures in the comments were measured on the
 * built packages and are there to size the defects, not to be asserted.
 *
 * Both defects these properties found are fixed, and their properties now
 * pass: a classified payload is refused past a depth or a path length, and a
 * revocation pattern past two repeating quantifiers.
 */

import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { SensitiveString, withRevealContext } from '../index.js';
import { type ClassificationSpec } from '../entry/classification.js';
import { sensitiveTemplate } from '../entry/template.js';
import { checkClassifiedFieldsWrapped, wrapSensitiveByClassification } from '../entry/wrap.js';
import { Revocations } from '@platform-sec/sensitive-string-lite/revocation';
import {
  MAX_CLASSIFIED_DEPTH,
  MAX_CLASSIFIED_PATH_LENGTH,
} from '../../../sensitive-lite/src/wrap.js';
import { propertyParams } from './fixtures/property-params.js';

const CANARY = 'LEAKED_SECRET_abc123xyz';
const SEED = 0x5eed_0005;

/** A pattern that counts the characters it is asked to test. */
class CountingRegExp extends RegExp {
  scanned = 0;

  override test(input: string): boolean {
    this.scanned += input.length;
    return super.test(input);
  }
}

/** A payload `depth` levels deep, with `width` leaves at the bottom, every key `keyLength` long. */
function chain(depth: number, width: number, keyLength: number): object {
  const key = 'k'.repeat(keyLength);
  const bottom: Record<string, string> = {};
  for (let index = 0; index < width; index++) bottom[`f${index}`] = CANARY;
  let node: object = bottom;
  for (let level = 0; level < depth; level++) node = { [key]: node };
  return node;
}

/** Characters the rule scanned, per byte of the payload's JSON. */
function scannedPerByte(payload: object, run: (spec: ClassificationSpec) => void): number {
  const pattern = new CountingRegExp('password', 'i');
  run({ rules: [{ pattern, klass: 'credential' }], fallback: 'plain' });
  return pattern.scanned / JSON.stringify(payload).length;
}

const params = <T>(numRuns: number): fc.Parameters<T> => propertyParams<T>(SEED, numRuns);

describe('classification, work per byte of payload', () => {
  it('a flat or shallow payload costs a bounded number of scanned characters per byte', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 3 }),
        fc.integer({ min: 1, max: 400 }),
        fc.integer({ min: 1, max: 30 }),
        (depth, width, keyLength) => {
          const payload = chain(depth, width, keyLength);
          const wrap = scannedPerByte(payload, (spec) =>
            wrapSensitiveByClassification(payload, spec)
          );
          const check = scannedPerByte(payload, (spec) =>
            checkClassifiedFieldsWrapped(payload, spec)
          );
          expect(wrap).toBeLessThanOrEqual(16);
          expect(check).toBeLessThanOrEqual(16);
        }
      ),
      params(60)
    );
  });

  // Every leaf is classified under its full dot path, and its index-free
  // path, so a rule scans the whole path again for each leaf: the work is
  // leaves x path length, while the payload is leaves + path length. The
  // `fields` map hashes the same strings, so a spec without rules pays it too.
  // Measured on the built packages before the caps, one call to
  // wrapSensitiveByClassification: a 559 KB body nested 2500 deep with 4000
  // leaves took 3.2 s, and a 478 KB body 60 levels deep under keys of 4000
  // characters, with 20 000 leaves, 6.1 s, so capping the depth alone left
  // the cost quadratic. Both walks refuse a payload past either cap.
  it('a deep or long-keyed payload is refused, or costs a bounded number of scanned characters per byte', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 100 }),
        fc.integer({ min: 1, max: 300 }),
        fc.integer({ min: 1, max: 300 }),
        (depth, width, keyLength) => {
          const payload = chain(depth, width, keyLength);
          const longestPath = depth * (keyLength + 1) + `f${width - 1}`.length;
          const refused =
            depth + 1 > MAX_CLASSIFIED_DEPTH || longestPath > MAX_CLASSIFIED_PATH_LENGTH;

          for (const run of [
            (spec: ClassificationSpec) => wrapSensitiveByClassification(payload, spec),
            (spec: ClassificationSpec) => checkClassifiedFieldsWrapped(payload, spec),
          ]) {
            if (refused) {
              expect(() => scannedPerByte(payload, run)).toThrow(TypeError);
            } else {
              expect(scannedPerByte(payload, run)).toBeLessThanOrEqual(64);
            }
          }
        }
      ),
      params(60)
    );
  });

  it('refuses past 64 levels and past a 256-character dot path, and not at either', () => {
    const spec: ClassificationSpec = { fallback: 'credential' };
    const nested = (levels: number): object => {
      let node: object = { secret: CANARY };
      for (let level = 1; level < levels; level++) node = { a: node };
      return node;
    };
    // `k.k...k.secret`, the leaf's dot path `length` characters long.
    const pathOf = (length: number): object => ({ ['k'.repeat(length - 7)]: { secret: CANARY } });
    // The same length reached through array indices, which the dot path counts.
    const indexed = (length: number): object => ({
      ['k'.repeat(length - 9)]: [{ secret: CANARY }],
    });

    for (const run of [
      (payload: object) => wrapSensitiveByClassification(payload, spec),
      (payload: object) => checkClassifiedFieldsWrapped(payload, spec),
    ]) {
      expect(() => run(nested(64))).not.toThrow();
      expect(() => run(pathOf(256))).not.toThrow();
      expect(() => run(indexed(256))).not.toThrow();

      for (const [payload, message] of [
        [nested(65), /more than 64 levels deep/],
        [pathOf(257), /dot path is 257 characters/],
        [indexed(257), /dot path is 257 characters/],
      ] as const) {
        let error: unknown;
        try {
          run(payload);
        } catch (caught) {
          error = caught;
        }
        expect(error).toBeInstanceOf(TypeError);
        expect((error as Error).message).toMatch(message);
        expect((error as Error).message).not.toContain(CANARY);
      }
    }
  });
  it('refuses a payload nested thousands deep with the TypeError, not a stack overflow', () => {
    let node: object = { secret: CANARY };
    for (let level = 0; level < 50_000; level++) node = { a: node };
    const spec: ClassificationSpec = { fallback: 'credential' };

    expect(() => wrapSensitiveByClassification(node, spec)).toThrow(/more than 64 levels deep/);
    expect(() => checkClassifiedFieldsWrapped(node, spec)).toThrow(/more than 64 levels deep/);
  });

  it('refuses a long path in an array of strings, and before a rule scans it', () => {
    // A string element of an array is a leaf as an object's string is.
    const listed = { ['k'.repeat(260)]: [CANARY] };
    const pattern = new CountingRegExp('password', 'i');
    const spec: ClassificationSpec = {
      rules: [{ pattern, klass: 'credential' }],
      fallback: 'plain',
    };

    expect(() => wrapSensitiveByClassification(listed, spec)).toThrow(/dot path is 262/);
    expect(() => checkClassifiedFieldsWrapped(listed, spec)).toThrow(/dot path is 262/);
    expect(pattern.scanned).toBe(0);
  });
});

describe('revocation patterns', () => {
  // The nested-quantifier heuristic documents that it "says nothing about
  // backtracking that arises between groups rather than inside one", and
  // those are what these are: several unbounded quantifiers over overlapping
  // atoms in sequence, polynomial in the label's length. A label came from
  // the wire unbounded (fixed: a label is at most 256 characters, and a
  // pattern's backtracking is budgeted, below). Measured before the
  // fix, one reveal of a value deserialized with a
  // label of 'a' repeated n times under /.*a.*a.*a.*b/: n = 100, 174 ms;
  // n = 150, 1.4 s; n = 250, 75 s. Under /\w+\d+\w+$/ with '1' repeated n
  // times and a '-': n = 151, 44 ms; n = 251, 4 s.
  const polynomial = [/.*a.*a.*a.*b/, /\w+\d+\w+$/, /^.*.*.*.*x$/, /\d+\d+\d+\d+-/];

  it('revokeByPattern refuses a pattern whose backtracking is polynomial in the label', () => {
    fc.assert(
      fc.property(fc.constantFrom(...polynomial), (pattern) => {
        // The lists a class is given, which check patterns as the process-wide
        // revokeByPattern() does, without touching process state.
        expect(() => new Revocations().revokeByPattern(pattern, 'rotated')).toThrow(TypeError);
      }),
      params(polynomial.length * 4)
    );
  });

  // Choices in sequence multiply, so the check budgets them: an unbounded
  // quantifier 8 bits, `?` 1, a range or an alternation log2 of its choices,
  // 16 in all. The first version counted repeating quantifiers alone, which
  // let `?` and empty alternations through: one `.*`, eight `a?` and another
  // `.*` took 4.6 s per test against 256 `a`, and as many `(a|)`, 4.9 s.
  const accepted = [
    /^svc-.*-prod-.*$/,
    /\w+\d+$/,
    /.*a.*b/,
    /^https?:\/\/.*$/,
    /^svc-.*-(prod|staging)?$/,
    new RegExp(`.*${'a?'.repeat(8)}!`),
    /.*?a.*?b/,
    // A fixed count chooses nothing.
    /^backup-\d{4}-\d{2}-\d{2}$/,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    // Escapes, classes and group prefixes hold no quantifier.
    /[*+]x\*\+.*a.*b/,
    /^\u{61}\u{62}\u{63}-key$/u,
    /^\p{L}+-.*$/u,
    // A nested class, under `v`, which the compile target cannot write as a literal.
    new RegExp('^[[a-z]*]-.*-.*$', 'v'),
    /^(?<env>prod|dev)-.*$/,
  ];
  const overBudget = [
    /^a.*-b.*-c.*$/,
    new RegExp(`.*${'a?'.repeat(8)}.*!`),
    new RegExp(`.*${'(a|)'.repeat(8)}.*!`),
    /.*a?.*!/,
    /.*a{2,}.*b/,
    /.*a{1,4}a{1,4}.*b/,
  ];

  it('accepts a pattern within the backtracking budget', () => {
    for (const pattern of accepted) {
      expect(
        () => new Revocations().revokeByPattern(pattern, 'rotated'),
        String(pattern)
      ).not.toThrow();
    }
  });

  it('refuses a pattern over the backtracking budget, and one with a backreference', () => {
    for (const pattern of overBudget) {
      expect(() => new Revocations().revokeByPattern(pattern, 'rotated'), String(pattern)).toThrow(
        /ways to match a label, and a pattern may try 2\^16/
      );
    }
    for (const pattern of [/(.*)(.*)\2\1!/, /(.*).*\1\1!/, /(?<x>a)\k<x>/]) {
      expect(() => new Revocations().revokeByPattern(pattern, 'rotated'), String(pattern)).toThrow(
        /uses a backreference/
      );
    }
  });

  it('refuses a label longer than 256 characters, constructed or deserialized', () => {
    expect(() => new SensitiveString(CANARY, 'credential', 'l'.repeat(256))).not.toThrow();
    expect(() => new SensitiveString(CANARY, 'credential', 'l'.repeat(257))).toThrow(RangeError);
    const wire = { ...new SensitiveString(CANARY, 'credential', 'ok').serialize() };
    expect(() => SensitiveString.deserialize({ ...wire, label: 'l'.repeat(257) })).toThrow(
      /label is longer than 256 characters/
    );
    expect(() => new SensitiveString(CANARY, 'credential', CANARY.repeat(20))).toThrow(
      expect.objectContaining({ message: expect.not.stringContaining(CANARY) as unknown })
    );
  });

  it('refuses a label that is not a string, which would reach a pattern unbounded', () => {
    const toStringLabel = { toString: () => 'l'.repeat(5000) };
    for (const label of [new String('l'.repeat(5000)), ['l'.repeat(5000)], toStringLabel, 42]) {
      expect(() => new SensitiveString(CANARY, 'credential', label as unknown as string)).toThrow(
        TypeError
      );
    }
  });

  it('refuses a composed label past 256 characters before reading the sources', () => {
    let audits = 0;
    const counted = (fn: () => unknown): unknown =>
      withRevealContext({ name: 'test', auditReveal: () => audits++ }, fn);
    const long = new SensitiveString(CANARY, 'credential', 'x'.repeat(200), { maxReveals: 1 });
    const other = new SensitiveString(CANARY, 'credential', 'y'.repeat(200));
    const near = new SensitiveString(CANARY, 'credential', 'z'.repeat(252), { maxReveals: 1 });

    const refusals: [() => unknown, RegExp][] = [
      [() => long.concat(other), /^concat: a label is at most 256/],
      [() => near.hash('sha256'), /^hash: a label is at most 256/],
      [() => near.hmac('sha256', 'key-bytes-of-some-length'), /^hmac: a label is at most 256/],
      [() => near.matchGroups(/(?<group>.)/), /^matchGroups: a label is at most 256/],
      [
        () => sensitiveTemplate({ label: 'l'.repeat(257) })`v=${long}`,
        /^sensitiveTemplate: a label is at most 256/,
      ],
    ];

    for (const [run, message] of refusals) {
      expect(() => counted(run)).toThrow(message);
    }

    // Nothing was audited or charged: each budget of one is still unspent.
    expect(audits).toBe(0);
    expect(long.reveal({ name: 'after', reason: 'test' })).toBe(CANARY);
    expect(near.reveal({ name: 'after', reason: 'test' })).toBe(CANARY);
  });

  it('revokeByPattern refuses the nested quantifiers it documents, and accepts a plain one', () => {
    expect(() => new Revocations().revokeByPattern(/^svc-.*-key$/, 'rotated')).not.toThrow();
    for (const pattern of [/(a+)+$/, /(a*)*b/, /(a|aa)+$/, /((ab)*)+c/, /(?:x+){2,}y/]) {
      expect(() => new Revocations().revokeByPattern(pattern, 'rotated')).toThrow(
        /nested quantifier/
      );
    }
  });
});
