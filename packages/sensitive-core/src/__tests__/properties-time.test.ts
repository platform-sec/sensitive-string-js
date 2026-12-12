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
import {
  SensitiveString,
  checkClassifiedFieldsWrapped,
  wrapSensitiveByClassification,
  type ClassificationSpec,
} from '../index.js';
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

  it('refuses past 64 levels and past a 1024-character dot path, and not at either', () => {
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
      expect(() => run(pathOf(1024))).not.toThrow();
      expect(() => run(indexed(1024))).not.toThrow();

      for (const [payload, message] of [
        [nested(65), /more than 64 levels deep/],
        [pathOf(1025), /dot path is 1025 characters/],
        [indexed(1025), /dot path is 1025 characters/],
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
});

describe('revocation patterns', () => {
  // The nested-quantifier heuristic documents that it "says nothing about
  // backtracking that arises between groups rather than inside one", and
  // those are what these are: several unbounded quantifiers over overlapping
  // atoms in sequence, polynomial in the label's length. A label comes from
  // the wire unbounded (fixed: a label is at most 256 characters, and a
  // pattern applies at most two repeating quantifiers). Measured before the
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

  it('accepts two repeating quantifiers, the most a label of the longest length makes cheap', () => {
    for (const pattern of [/^svc-.*-prod-.*$/, /\w+\d+$/, /.*a.*b/]) {
      expect(() => new Revocations().revokeByPattern(pattern, 'rotated')).not.toThrow();
    }
    expect(() => new Revocations().revokeByPattern(/^a.*-b.*-c.*$/, 'rotated')).toThrow(
      /applies 3 repeating quantifiers/
    );
    // Inside a character class and escaped, neither is a quantifier.
    expect(() => new Revocations().revokeByPattern(/[*+]x\*\+.*a.*b/, 'rotated')).not.toThrow();
  });

  it('refuses a label longer than 256 characters, constructed or deserialized', () => {
    expect(() => new SensitiveString(CANARY, 'credential', 'l'.repeat(256))).not.toThrow();
    expect(() => new SensitiveString(CANARY, 'credential', 'l'.repeat(257))).toThrow(RangeError);
    const wire = { ...new SensitiveString(CANARY, 'credential', 'ok').serialize() };
    expect(() => SensitiveString.deserialize({ ...wire, label: 'l'.repeat(257) })).toThrow(
      /label is longer than 256 characters/
    );
    try {
      new SensitiveString(CANARY, 'credential', CANARY.repeat(20));
    } catch (error) {
      expect(String(error)).not.toContain(CANARY);
    }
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
