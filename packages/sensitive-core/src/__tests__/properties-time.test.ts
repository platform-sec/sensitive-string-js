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
 * `it.fails` pins a defect: see the note at the top of
 * properties-walkers.test.ts.
 */

import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  checkClassifiedFieldsWrapped,
  wrapSensitiveByClassification,
  type ClassificationSpec,
} from '../index.js';
import { Revocations } from '@platform-sec/sensitive-string-lite/revocation';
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
  // leaves x depth x key length, while the payload is leaves + depth x key
  // length. The `fields` map hashes the same strings, so a spec without rules
  // pays it too. Measured on the built packages, one call to
  // wrapSensitiveByClassification: a flat 1.29 MB body with 100 000 leaves
  // takes 315 ms; a 164 KB body nested 1000 deep with 5000 leaves, 509 ms; a
  // 559 KB body nested 2500 deep with 4000 leaves, 3.2 s. For a request body
  // that is quadratic in its size.
  it.fails('a deep payload costs a bounded number of scanned characters per byte', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 300 }),
        fc.integer({ min: 1, max: 300 }),
        fc.integer({ min: 1, max: 30 }),
        (depth, width, keyLength) => {
          const payload = chain(depth, width, keyLength);
          expect(
            scannedPerByte(payload, (spec) => wrapSensitiveByClassification(payload, spec))
          ).toBeLessThanOrEqual(64);
        }
      ),
      params(60)
    );
  });
});

describe('revocation patterns', () => {
  // The nested-quantifier heuristic documents that it "says nothing about
  // backtracking that arises between groups rather than inside one", and
  // those are what these are: several unbounded quantifiers over overlapping
  // atoms in sequence, polynomial in the label's length. A label comes from
  // the wire unbounded. Measured, one reveal of a value deserialized with a
  // label of 'a' repeated n times under /.*a.*a.*a.*b/: n = 100, 174 ms;
  // n = 150, 1.4 s; n = 250, 75 s. Under /\w+\d+\w+$/ with '1' repeated n
  // times and a '-': n = 151, 44 ms; n = 251, 4 s.
  const polynomial = [/.*a.*a.*a.*b/, /\w+\d+\w+$/, /^.*.*.*.*x$/, /\d+\d+\d+\d+-/];

  it.fails(
    'revokeByPattern refuses a pattern whose backtracking is polynomial in the label',
    () => {
      fc.assert(
        fc.property(fc.constantFrom(...polynomial), (pattern) => {
          // The lists a class is given, which check patterns as the process-wide
          // revokeByPattern() does, without touching process state.
          expect(() => new Revocations().revokeByPattern(pattern, 'rotated')).toThrow(TypeError);
        }),
        params(polynomial.length * 4)
      );
    }
  );

  it('revokeByPattern refuses the nested quantifiers it documents, and accepts a plain one', () => {
    expect(() => new Revocations().revokeByPattern(/^svc-.*-key$/, 'rotated')).not.toThrow();
    for (const pattern of [/(a+)+$/, /(a*)*b/, /(a|aa)+$/, /((ab)*)+c/, /(?:x+){2,}y/]) {
      expect(() => new Revocations().revokeByPattern(pattern, 'rotated')).toThrow(
        /nested quantifier/
      );
    }
  });
});
