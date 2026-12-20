/**
 * Property-based tests of bulk wrapping: `wrapSensitiveByPath`,
 * `unwrapSensitiveByPath`, `checkSensitiveFieldsWrapped`,
 * `wrapSensitiveByClassification` and `checkClassifiedFieldsWrapped`.
 *
 * Payloads are JSON-shaped, as a parsed request body is, with the keys a body
 * chooses to make trouble with: `__proto__` (an own data property, which is
 * what JSON.parse makes of it), `constructor`, `prototype`, a dotted key, the
 * empty key, and digit keys, inside objects, arrays and nested arrays.
 *
 * The oracle resolves a dot path by own properties alone and names a leaf the
 * way the classification documents (the dot path with indices, the same path
 * without them, the nearest key), independently of the module's walk.
 *
 * `it.fails` pins a defect: see the note at the top of
 * properties-walkers.test.ts.
 */

import fc from 'fast-check';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SensitiveString } from '../index.js';
import {
  compileClassification,
  type ClassificationSpec,
  type FieldClass,
} from '../entry/classification.js';
import {
  checkClassifiedFieldsWrapped,
  checkSensitiveFieldsWrapped,
  unwrapSensitiveByPath,
  wrapSensitiveByClassification,
  wrapSensitiveByPath,
  type SensitiveFieldConfig,
} from '../entry/wrap.js';
import {
  changedPrototypes,
  snapshotPrototypes,
  type PrototypeSnapshot,
} from './fixtures/prototype-snapshot.js';
import { propertyParams } from './fixtures/property-params.js';

const CANARY = 'LEAKED_SECRET_abc123xyz';
const SEED = 0x5eed_0003;
const RUNS = 300;
const CTX = { name: 'properties-wrap' };

const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

type Json =
  | string
  | number
  | boolean
  | null
  | Json[]
  | { readonly entries: readonly (readonly [string, Json])[] };

const keyArb = fc.oneof(
  {
    weight: 3,
    arbitrary: fc.constantFrom(
      'a',
      'b',
      'password',
      'token',
      'db',
      'constructor',
      '__proto__',
      'prototype',
      'a.b',
      '',
      '0',
      'hasOwnProperty'
    ),
  },
  { weight: 1, arbitrary: fc.string({ maxLength: 4 }) }
);

const leafArb: fc.Arbitrary<Json> = fc.oneof(
  { weight: 4, arbitrary: fc.constantFrom<Json>(CANARY, 'plain', '') },
  { weight: 1, arbitrary: fc.oneof(fc.integer(), fc.boolean(), fc.constant(null)) }
);

const jsonArb: fc.Arbitrary<Json> = fc.letrec<{ node: Json }>((tie) => ({
  node: fc.oneof(
    { depthSize: 'small', maxDepth: 5 },
    leafArb,
    fc.array(tie('node'), { maxLength: 3 }),
    fc.array(fc.tuple(keyArb, tie('node')), { maxLength: 4 }).map((entries): Json => ({ entries }))
  ),
})).node;

const rootArb = fc
  .array(fc.tuple(keyArb, jsonArb), { minLength: 1, maxLength: 5 })
  .map((entries): Json => ({ entries }));

/** Build the payload a JSON body would parse to: every key an own data property. */
function build(node: Json): unknown {
  if (Array.isArray(node)) return node.map(build);
  if (node !== null && typeof node === 'object') {
    const target: Record<string, unknown> = {};
    for (const [key, child] of node.entries) {
      Object.defineProperty(target, key, {
        value: build(child),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return target;
  }
  return node;
}

/** A description of a value by own properties, for comparing before and after. */
function describeValue(value: unknown): unknown {
  if (value instanceof SensitiveString) return { instance: value.klass as string };
  if (Array.isArray(value)) return (value as unknown[]).map(describeValue);
  if (value !== null && typeof value === 'object') {
    return {
      proto: Object.getPrototypeOf(value) === Object.prototype ? 'Object' : 'other',
      own: Object.getOwnPropertyNames(value).map((key) => [
        key,
        describeValue((Object.getOwnPropertyDescriptor(value, key) as PropertyDescriptor).value),
      ]),
    };
  }
  return value;
}

/** Resolve a dot path through own properties alone. */
function resolveOwn(root: unknown, path: string): { found: boolean; value: unknown } {
  let current: unknown = root;
  for (const part of path.split('.')) {
    if (current === null || typeof current !== 'object' || !Object.hasOwn(current, part)) {
      return { found: false, value: undefined };
    }
    current = (Object.getOwnPropertyDescriptor(current, part) as PropertyDescriptor).value;
  }
  return { found: true, value: current };
}

/** Every leaf of a payload with its dot path, its index-free path, and its nearest key. */
interface Leaf {
  readonly path: string;
  readonly keyPath: string;
  readonly key: string;
  readonly value: unknown;
}

function leaves(value: unknown, path = '', keyPath = '', key = ''): Leaf[] {
  const join = (base: string, part: string): string => (base === '' ? part : `${base}.${part}`);
  if (value instanceof SensitiveString) return [{ path, keyPath, key, value }];
  if (Array.isArray(value)) {
    return value.flatMap((item, index) => leaves(item, join(path, String(index)), keyPath, key));
  }
  if (value !== null && typeof value === 'object') {
    return Object.getOwnPropertyNames(value).flatMap((entry) =>
      leaves(
        (Object.getOwnPropertyDescriptor(value, entry) as PropertyDescriptor).value,
        join(path, entry),
        join(keyPath, entry),
        entry
      )
    );
  }
  return [{ path, keyPath, key, value }];
}

/** Every string at or under an array, through nested arrays. */
function arrayStrings(value: unknown): unknown[] {
  return Array.isArray(value) ? value.flatMap(arrayStrings) : [value];
}

const isWrappableArray = (value: unknown): boolean =>
  Array.isArray(value) && value.every((item) => typeof item === 'string' || isWrappableArray(item));

// ---------------------------------------------------------------------------
// Configs and specs
// ---------------------------------------------------------------------------

const klassArb = fc.constantFrom<'credential' | 'sensitive'>('credential', 'sensitive');

/** A path config: some of the payload's own paths, and some made up. */
function configArb(payload: unknown): fc.Arbitrary<SensitiveFieldConfig> {
  const real = [
    ...new Set(
      leaves(payload).flatMap(({ path }) => {
        const parts = path.split('.');
        return parts.map((_part, index) => parts.slice(0, index + 1).join('.'));
      })
    ),
  ];
  const pathArb =
    real.length === 0
      ? fc.string()
      : fc.oneof(fc.constantFrom(...real), fc.string({ maxLength: 6 }));
  return fc
    .array(
      fc.tuple(
        pathArb,
        fc.oneof(
          klassArb,
          klassArb.map((klass) => ({ klass, label: 'l' }))
        )
      ),
      {
        maxLength: 5,
      }
    )
    .map((pairs) => {
      const config: SensitiveFieldConfig = {};
      for (const [path, value] of pairs) {
        Object.defineProperty(config, path, {
          value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return config;
    });
}

const fieldClassArb = fc.constantFrom<FieldClass>('credential', 'sensitive', 'plain');

const patternArb = fc.constantFrom(
  /password/i,
  /token/,
  /token/g,
  /^a/,
  /^a/y,
  /\./,
  /^$/,
  /__proto__/,
  /constructor/,
  /\d/
);

function specArb(payload: unknown): fc.Arbitrary<ClassificationSpec> {
  const names = [
    ...new Set(leaves(payload).flatMap(({ path, keyPath, key }) => [path, keyPath, key])),
    'password',
    'a.b',
  ];
  return fc.record(
    {
      fields: fc
        .array(fc.tuple(fc.constantFrom(...names), fieldClassArb), { maxLength: 4 })
        .map((pairs) => {
          const fields: Record<string, FieldClass> = {};
          for (const [name, klass] of pairs) {
            Object.defineProperty(fields, name, {
              value: klass,
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
          return fields;
        }),
      rules: fc.array(fc.record({ pattern: patternArb, klass: fieldClassArb }), { maxLength: 3 }),
      fallback: fieldClassArb,
    },
    { requiredKeys: [] }
  );
}

let before: PrototypeSnapshot;

beforeEach(() => {
  before = snapshotPrototypes();
});

afterEach(() => {
  expect(changedPrototypes(before, snapshotPrototypes())).toEqual([]);
});

const params = <T>(numRuns = RUNS): fc.Parameters<T> => propertyParams<T>(SEED, numRuns);

const withConfig = rootArb.chain((node) => {
  const payload = build(node);
  return fc.tuple(fc.constant(node), configArb(payload));
});

const withSpec = rootArb.chain((node) => {
  const payload = build(node);
  return fc.tuple(fc.constant(node), specArb(payload));
});

// ---------------------------------------------------------------------------
// Path wrapping
// ---------------------------------------------------------------------------

describe('wrapSensitiveByPath, generated payloads and configs', () => {
  it('wraps every string at a declared path, and every string element of an array there', () => {
    fc.assert(
      fc.property(withConfig, ([node, config]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByPath(payload as object, config);

        for (const [path, field] of Object.entries(config)) {
          // The path helpers refuse to route through these three names, and
          // say so (own-property.ts); a path naming one is left alone.
          if (path.split('.').some((part) => RESERVED.has(part))) continue;
          const original = resolveOwn(payload, path);
          if (!original.found) continue;
          const klass = typeof field === 'string' ? field : field.klass;
          const now = resolveOwn(wrapped, path).value;

          if (typeof original.value === 'string') {
            expect(now).toBeInstanceOf(SensitiveString);
            // An array declared at a shorter path wraps this element first,
            // under its own class; see the overlapping-paths pin below.
            const covered = Object.keys(config).some(
              (other) => other !== path && path.startsWith(`${other}.`)
            );
            if (!covered) expect((now as SensitiveString).klass).toBe(klass);
          } else if (Array.isArray(original.value)) {
            for (const element of arrayStrings(now)) {
              if (typeof element === 'string') {
                throw new Error(`a string element under '${path}' stayed unwrapped`);
              }
            }
          }
        }
      }),
      params()
    );
  });

  it('never mutates its input and never emits the canary at a wrapped path', () => {
    fc.assert(
      fc.property(withConfig, ([node, config]) => {
        const payload = build(node);
        const snapshot = JSON.stringify(describeValue(payload));
        const wrapped = wrapSensitiveByPath(payload as object, config);
        expect(JSON.stringify(describeValue(payload))).toBe(snapshot);

        const json = JSON.stringify(wrapped);
        for (const path of Object.keys(config)) {
          const original = resolveOwn(payload, path);
          if (
            original.found &&
            original.value === CANARY &&
            !path.split('.').some((p) => RESERVED.has(p))
          ) {
            expect(JSON.stringify(resolveOwn(JSON.parse(json), path).value)).not.toContain(CANARY);
          }
        }
      }),
      params()
    );
  });

  it('unwrapSensitiveByPath undoes wrapSensitiveByPath exactly', () => {
    fc.assert(
      fc.property(withConfig, ([node, config]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByPath(payload as object, config);
        const unwrapped = unwrapSensitiveByPath(wrapped, config, CTX);
        expect(describeValue(unwrapped)).toEqual(describeValue(payload));
      }),
      params()
    );
  });

  it('checkSensitiveFieldsWrapped reports no path whose string or string array was wrapped', () => {
    fc.assert(
      fc.property(withConfig, ([node, config]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByPath(payload as object, config);
        const { unwrappedPaths } = checkSensitiveFieldsWrapped(wrapped, config);
        for (const path of unwrappedPaths) {
          const original = resolveOwn(payload, path).value;
          expect(typeof original === 'string' || isWrappableArray(original)).toBe(false);
        }
      }),
      params()
    );
  });
});

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/** The class the spec gives a leaf, by the three names the module documents. */
function expectedClass(spec: ClassificationSpec, leaf: Leaf): FieldClass | undefined {
  const aliases = leaf.path === leaf.keyPath ? [leaf.key] : [leaf.keyPath, leaf.key];
  return compileClassification(spec).classify(leaf.path, aliases);
}

describe('wrapSensitiveByClassification, generated payloads and specs', () => {
  it('wraps exactly the string leaves the spec classifies, under the class it names', () => {
    fc.assert(
      fc.property(withSpec, ([node, spec]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByClassification(payload as object, spec);
        // Matched by position rather than by path: a root key '' makes two
        // leaves share a dot path ({'': ['x']} and {'0': 'x'} both name '0'),
        // and the clone keeps the order of the original's own keys.
        const before = leaves(payload);
        const after = leaves(wrapped);
        expect(after.length).toBe(before.length);

        for (const [index, leaf] of before.entries()) {
          const now = after[index]!.value;
          if (typeof leaf.value !== 'string') {
            expect(now).toBe(leaf.value);
            continue;
          }
          const klass = expectedClass(spec, leaf);
          if (klass === undefined || klass === 'plain') {
            expect(now).toBe(leaf.value);
          } else {
            expect(now, `'${leaf.path}' should be a ${klass}`).toBeInstanceOf(SensitiveString);
            expect((now as SensitiveString).klass).toBe(klass);
          }
        }
      }),
      params()
    );
  });

  it('never mutates its input', () => {
    fc.assert(
      fc.property(withSpec, ([node, spec]) => {
        const payload = build(node);
        const snapshot = JSON.stringify(describeValue(payload));
        wrapSensitiveByClassification(payload as object, spec);
        expect(JSON.stringify(describeValue(payload))).toBe(snapshot);
      }),
      params()
    );
  });

  it('checkClassifiedFieldsWrapped reports nothing on its own output, and every classified leaf before', () => {
    fc.assert(
      fc.property(withSpec, ([node, spec]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByClassification(payload as object, spec);
        expect(checkClassifiedFieldsWrapped(wrapped, spec)).toEqual({
          allWrapped: true,
          unwrappedPaths: [],
        });

        const classified = leaves(payload)
          .filter((leaf) => typeof leaf.value === 'string')
          .filter((leaf) => {
            const klass = expectedClass(spec, leaf);
            return klass !== undefined && klass !== 'plain';
          })
          .map((leaf) => leaf.path);
        expect(checkClassifiedFieldsWrapped(payload, spec).unwrappedPaths.sort()).toEqual(
          classified.sort()
        );
      }),
      params()
    );
  });

  it('a fallback spec leaves no canary in the JSON of its output', () => {
    fc.assert(
      fc.property(
        rootArb,
        fc.constantFrom<FieldClass>('credential', 'sensitive'),
        (node, fallback) => {
          const wrapped = wrapSensitiveByClassification(build(node) as object, { fallback });
          expect(JSON.stringify(wrapped)).not.toContain(CANARY);
        }
      ),
      params()
    );
  });
});

// ---------------------------------------------------------------------------
// Pinned defects
// ---------------------------------------------------------------------------

describe('defects the properties found', () => {
  // Every defect below is fixed, and each comment describes it as it stood
  // before the fix: what the test beside it now keeps from coming back.

  // getByParts answers `undefined` for a path through `constructor`,
  // `prototype` or `__proto__`, and for a key under an array of objects, so
  // wrapSensitiveByPath skips the string there, which own-property.ts
  // documents for the reserved names. checkSensitiveFieldsWrapped then reads
  // the same `undefined` as "absent is not unwrapped" and answers
  // allWrapped: true about a payload holding the string in the clear. Only
  // validateSensitiveFieldConfig says anything, and it calls the path missing.
  it('checkSensitiveFieldsWrapped reports a string left at a declared path (generated)', () => {
    fc.assert(
      fc.property(withConfig, ([node, config]) => {
        const payload = build(node);
        const wrapped = wrapSensitiveByPath(payload as object, config);
        const { unwrappedPaths } = checkSensitiveFieldsWrapped(wrapped, config);
        for (const path of Object.keys(config)) {
          const now = resolveOwn(wrapped, path);
          if (now.found && typeof now.value === 'string') expect(unwrappedPaths).toContain(path);
        }
      }),
      params()
    );
  });

  /** A string at a declared path is either wrapped or reported by the check. */
  function wrappedOrReported(
    body: object,
    config: SensitiveFieldConfig,
    at: (o: never) => unknown
  ): boolean {
    const wrapped = wrapSensitiveByPath(body, config);
    return (
      at(wrapped as never) instanceof SensitiveString ||
      !checkSensitiveFieldsWrapped(wrapped, config).allWrapped
    );
  }

  it('minimal: a header named constructor', () => {
    const body = { headers: { constructor: CANARY } };
    expect(
      wrappedOrReported(
        body,
        { 'headers.constructor': 'credential' },
        (o: { headers: Record<string, unknown> }) =>
          Object.getOwnPropertyDescriptor(o.headers, 'constructor')?.value
      )
    ).toBe(true);
  });

  it('minimal: a field under an array of objects', () => {
    const body = { cards: [{ pan: CANARY }] };
    expect(
      wrappedOrReported(body, { 'cards.pan': 'sensitive' }, (o: typeof body) => o.cards[0]!.pan)
    ).toBe(true);
  });

  // Two declared paths that overlap, an array and one element of it: the
  // config is applied in key order, the array path wraps every element under
  // its class, and the element's own declaration then finds an instance and
  // is skipped. A field declared credential arrives as sensitive. Found with
  // PROPERTY_SEED=22 PROPERTY_RUN_SCALE=40 by the first path property, path
  // "21:56:3:2", config {"9":"credential","9.2.1":"sensitive"}.
  it('minimal: an element declared credential under an array declared sensitive', () => {
    const body = { keys: ['public-id', CANARY] };
    const config: SensitiveFieldConfig = { keys: 'sensitive', 'keys.1': 'credential' };
    const wrapped = wrapSensitiveByPath(body, config);
    expect((wrapped.keys[1] as unknown as SensitiveString).klass).toBe('credential');
  });

  it('lets the deeper of two overlapping array declarations win, in either order', () => {
    const body = { keys: [['public-id', CANARY]] };
    for (const config of [
      { keys: 'sensitive', 'keys.0': 'credential' },
      { 'keys.0': 'credential', keys: 'sensitive' },
    ] as SensitiveFieldConfig[]) {
      const wrapped = wrapSensitiveByPath(body, config);
      const inner = wrapped.keys[0] as unknown as SensitiveString[];
      expect(inner.map((value) => value.klass)).toEqual(['credential', 'credential']);
    }
  });

  // classify() returns `spec.fallback`, read live on every call, where every
  // other part of the spec is read once at compile and memoized. A spec
  // mutated after its first use keeps its old fields and rules and takes the
  // new fallback, unvalidated, so the wrap and a later check disagree.
  it('a compiled spec keeps the fallback it was compiled with', () => {
    const spec: { fallback: FieldClass } = { fallback: 'credential' };
    const body = { apiKey: CANARY };
    expect(wrapSensitiveByClassification(body, spec).apiKey).toBeInstanceOf(SensitiveString);
    spec.fallback = 'plain';
    expect(checkClassifiedFieldsWrapped(body, spec).unwrappedPaths).toEqual(['apiKey']);
  });
});
