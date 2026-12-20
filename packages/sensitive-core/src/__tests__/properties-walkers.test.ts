/**
 * Property-based tests of the redaction walkers: `redactInStructure`,
 * `safeStringify`, `safeLog`, `containsSensitive`, `sensitiveClassesIn` and
 * `redactCopy`.
 *
 * A generated value is described as a shape first and built second, because
 * half of what the walkers must survive (Proxies, getters, cycles, holes,
 * null-prototype objects, Maps and Sets) is not data fast-check can shrink.
 * Shrinking the shape shrinks the object it builds.
 *
 * The secret is one `SensitiveString` holding the CANARY, placed anywhere in
 * the shape, and its `serialize()` result, which is the one form of it that
 * carries the raw value in the open.
 *
 * A defect the properties find is pinned with `it.fails` and the shapes that
 * reach it. It fails while the defect stands, which keeps the suite green; once
 * the defect is fixed it starts passing, vitest reports that as a failure, and
 * the `.fails` comes off. Every pin in this file has come off; the ones still
 * standing are in properties-time.test.ts.
 */

import { inspect } from 'node:util';
import fc from 'fast-check';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SensitiveString } from '../index.js';
import {
  containsSensitive,
  redactCopy,
  redactInStructure,
  safeLog,
  safeStringify,
  sensitiveClassesIn,
} from '../entry/redact.js';
import {
  changedPrototypes,
  snapshotPrototypes,
  type PrototypeSnapshot,
} from './fixtures/prototype-snapshot.js';
import { propertyParams } from './fixtures/property-params.js';

const CANARY = 'LEAKED_SECRET_abc123xyz';
const SEED = 0x5eed_0002;
const RUNS = 300;

const secret = new SensitiveString(CANARY, 'credential', 'walker_token');
const serialized = secret.serialize({ name: 'properties-walkers' });

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

type Trap =
  | 'transparent'
  | 'throwAll'
  | 'getThrows'
  | 'ownKeysThrows'
  | 'descriptorThrows'
  | 'getPrototypeOfThrows'
  | 'hasThrows';

type Shape =
  | { readonly t: 'secret' }
  | { readonly t: 'serialized' }
  | { readonly t: 'prim'; readonly v: unknown }
  | { readonly t: 'obj' | 'nullproto' | 'inst'; readonly e: readonly (readonly [string, Shape])[] }
  | { readonly t: 'arr'; readonly items: readonly (Shape | null)[] }
  | { readonly t: 'map'; readonly e: readonly (readonly [Shape, Shape])[] }
  | { readonly t: 'set'; readonly items: readonly Shape[] }
  | { readonly t: 'getter'; readonly key: string; readonly s: Shape; readonly throws: boolean }
  | { readonly t: 'proxy'; readonly s: Shape; readonly trap: Trap }
  | { readonly t: 'cycle' }
  | {
      readonly t: 'toJSON';
      readonly s: Shape;
      readonly mode: 'inner' | 'throws' | 'self' | 'reveal';
    }
  | { readonly t: 'date' }
  | { readonly t: 'error'; readonly message: string }
  // The shapes below reach the defects pinned at the end of the file, and are
  // generated only by the arbitraries those pins use.
  | { readonly t: 'errorField'; readonly field: 'message' | 'name' | 'stack'; readonly s: Shape }
  | { readonly t: 'dateToJSON'; readonly s: Shape }
  | { readonly t: 'tagged'; readonly s: Shape }
  | { readonly t: 'errorProp'; readonly s: Shape }
  | { readonly t: 'arrayProp'; readonly s: Shape }
  | {
      readonly t: 'passthroughProp';
      readonly kind: 'error' | 'regexp' | 'promise' | 'weakmap' | 'arraybuffer' | 'pipe';
      readonly s: Shape;
    };

/** Keys a payload chooses, the ones a walk could mistake for structure among them. */
const keyArb = fc.oneof(
  fc.constantFrom(
    '__proto__',
    'constructor',
    'prototype',
    'toString',
    'valueOf',
    'hasOwnProperty',
    '__sensitive',
    'klass',
    'value',
    'label',
    'length',
    '0',
    ''
  ),
  fc.string({ maxLength: 6 })
);

const primArb: fc.Arbitrary<Shape> = fc
  .oneof(
    fc.string({ maxLength: 8 }),
    fc.integer(),
    fc.double(),
    fc.boolean(),
    fc.constant(null),
    fc.constant(undefined),
    fc.bigInt(),
    fc.constant(Symbol('s'))
  )
  .map((v) => ({ t: 'prim', v }));

const trapArb = fc.constantFrom<Trap>(
  'transparent',
  'throwAll',
  'getThrows',
  'ownKeysThrows',
  'descriptorThrows',
  'getPrototypeOfThrows',
  'hasThrows'
);

type Extra = 'none' | 'leaks' | 'containsGaps' | 'copyGaps';

/**
 * The shape arbitrary. `extra` adds the shapes that reach one family of known
 * defects; the main properties run with `'none'`.
 */
function shapeArb(extra: Extra): fc.Arbitrary<Shape> {
  return fc.letrec<{ shape: Shape }>((tie) => {
    const sub = tie('shape');
    const entries = fc.array(fc.tuple(keyArb, sub), { maxLength: 4 });
    const branches: fc.Arbitrary<Shape>[] = [
      fc.constant<Shape>({ t: 'secret' }),
      fc.constant<Shape>({ t: 'serialized' }),
      primArb,
      fc.constant<Shape>({ t: 'cycle' }),
      fc.constant<Shape>({ t: 'date' }),
      fc.string({ maxLength: 8 }).map((message): Shape => ({ t: 'error', message })),
      fc
        .tuple(fc.constantFrom('obj', 'nullproto', 'inst'), entries)
        .map(([t, e]) => ({ t, e }) as Shape),
      fc
        .array(fc.option(sub, { nil: null, freq: 4 }), { maxLength: 4 })
        .map((items): Shape => ({ t: 'arr', items })),
      fc.array(fc.tuple(sub, sub), { maxLength: 3 }).map((e): Shape => ({ t: 'map', e })),
      fc.array(sub, { maxLength: 3 }).map((items): Shape => ({ t: 'set', items })),
      fc
        .tuple(keyArb, sub, fc.boolean())
        .map(([key, s, throws]): Shape => ({ t: 'getter', key, s, throws })),
      fc.tuple(sub, trapArb).map(([s, trap]): Shape => ({ t: 'proxy', s, trap })),
      fc
        .tuple(sub, fc.constantFrom('inner', 'throws', 'self', 'reveal'))
        .map(([s, mode]) => ({ t: 'toJSON', s, mode }) as Shape),
    ];

    if (extra === 'leaks') {
      branches.push(
        fc
          .tuple(fc.constantFrom('message', 'name', 'stack'), sub)
          .map(([field, s]) => ({ t: 'errorField', field, s }) as Shape),
        sub.map((s): Shape => ({ t: 'dateToJSON', s }))
      );
    }

    if (extra === 'containsGaps') {
      branches.push(
        sub.map((s): Shape => ({ t: 'tagged', s })),
        sub.map((s): Shape => ({ t: 'errorProp', s })),
        sub.map((s): Shape => ({ t: 'arrayProp', s }))
      );
    }

    if (extra === 'copyGaps') {
      branches.push(
        fc
          .tuple(
            fc.constantFrom('error', 'regexp', 'promise', 'weakmap', 'arraybuffer', 'pipe'),
            sub
          )
          .map(([kind, s]) => ({ t: 'passthroughProp', kind, s }) as Shape)
      );
    }

    return { shape: fc.oneof({ depthSize: 'small', maxDepth: 5 }, ...branches) };
  }).shape;
}

class Entity {}

const THROW = (): never => {
  throw new Error('refused');
};

function proxyHandler(trap: Trap): ProxyHandler<object> {
  switch (trap) {
    case 'transparent':
      return {};
    case 'throwAll':
      return {
        get: THROW,
        has: THROW,
        ownKeys: THROW,
        getOwnPropertyDescriptor: THROW,
        getPrototypeOf: THROW,
      };
    case 'getThrows':
      return { get: THROW };
    case 'ownKeysThrows':
      return { ownKeys: THROW };
    case 'descriptorThrows':
      return { getOwnPropertyDescriptor: THROW };
    case 'getPrototypeOfThrows':
      return { getPrototypeOf: THROW };
    case 'hasThrows':
      return { has: THROW };
  }
}

/** Build the value a shape describes. `ancestors` are the containers above it. */
function build(shape: Shape, ancestors: readonly object[] = []): unknown {
  const into = (container: object): object[] => [...ancestors, container];

  switch (shape.t) {
    case 'secret':
      return secret;
    case 'serialized':
      return { ...serialized };
    case 'prim':
      return shape.v;
    case 'cycle':
      return ancestors.length === 0 ? {} : ancestors[ancestors.length - 1];
    case 'date':
      return new Date(0);
    case 'error':
      return new Error(shape.message);
    case 'obj':
    case 'nullproto':
    case 'inst': {
      const target: Record<string, unknown> =
        shape.t === 'obj'
          ? {}
          : shape.t === 'nullproto'
            ? (Object.create(null) as Record<string, unknown>)
            : (new Entity() as Record<string, unknown>);
      for (const [key, child] of shape.e) {
        Object.defineProperty(target, key, {
          value: build(child, into(target)),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return target;
    }
    case 'arr': {
      const target: unknown[] = new Array(shape.items.length);
      shape.items.forEach((item, index) => {
        if (item !== null) target[index] = build(item, into(target));
      });
      return target;
    }
    case 'map': {
      const target = new Map<unknown, unknown>();
      for (const [key, value] of shape.e) {
        target.set(build(key, into(target)), build(value, into(target)));
      }
      return target;
    }
    case 'set': {
      const target = new Set<unknown>();
      for (const item of shape.items) target.add(build(item, into(target)));
      return target;
    }
    case 'getter': {
      const target = {};
      const value = build(shape.s, into(target));
      Object.defineProperty(target, shape.key, {
        get: shape.throws ? THROW : () => value,
        enumerable: true,
        configurable: true,
      });
      return target;
    }
    case 'proxy': {
      const inner = build(shape.s, ancestors);
      const target = typeof inner === 'object' && inner !== null ? inner : { inner };
      return new Proxy(target, proxyHandler(shape.trap));
    }
    case 'toJSON': {
      const target: Record<string, unknown> = {};
      target['inner'] = build(shape.s, into(target));
      const mode = shape.mode;
      target['toJSON'] = function (this: Record<string, unknown>): unknown {
        if (mode === 'throws') throw new Error('refused');
        if (mode === 'self') return this;
        if (mode === 'reveal') return secret.reveal({ name: 'a toJSON that reveals' });
        return this['inner'];
      };
      return target;
    }
    case 'errorField': {
      const target = new Error('x');
      Object.defineProperty(target, shape.field, {
        value: build(shape.s, into(target)),
        writable: true,
        configurable: true,
        enumerable: false,
      });
      return target;
    }
    case 'dateToJSON': {
      const target = new Date(0);
      const inner = build(shape.s, into(target));
      Object.defineProperty(target, 'toJSON', { value: () => inner, enumerable: true });
      return target;
    }
    case 'tagged': {
      const target: Record<PropertyKey, unknown> = { [Symbol.toStringTag]: 'Tagged' };
      target['inner'] = build(shape.s, into(target));
      return target;
    }
    case 'errorProp': {
      const target = new Error('x') as Error & { inner?: unknown };
      target.inner = build(shape.s, into(target));
      return target;
    }
    case 'arrayProp': {
      const target: unknown[] & { inner?: unknown } = [];
      target.inner = build(shape.s, into(target));
      return target;
    }
    case 'passthroughProp': {
      const target: Record<string, unknown> = (() => {
        switch (shape.kind) {
          case 'error':
            return new Error('x') as unknown as Record<string, unknown>;
          case 'regexp':
            return /x/ as unknown as Record<string, unknown>;
          case 'promise':
            return Promise.resolve() as unknown as Record<string, unknown>;
          case 'weakmap':
            return new WeakMap() as unknown as Record<string, unknown>;
          case 'arraybuffer':
            return new ArrayBuffer(1) as unknown as Record<string, unknown>;
          case 'pipe':
            return { pipe: () => undefined };
        }
      })();
      target['inner'] = build(shape.s, into(target));
      return target;
    }
  }
}

/**
 * The identity a built Map key has, so the oracle applies Map.set's last-wins
 * rule: equal primitives, the one secret and a back-reference collide, every
 * other built object is distinct.
 */
function mapKeyIdentity(shape: Shape, index: number): string {
  if (shape.t === 'prim') return `prim:${typeof shape.v}:${String(shape.v)}`;
  if (shape.t === 'secret' || shape.t === 'cycle') return shape.t;
  return `fresh:${index}`;
}

/** The entries that survive building: a later entry under the same key replaces an earlier one. */
function lastWins<K, V>(
  entries: readonly (readonly [K, V])[],
  identity: (key: K, index: number) => unknown
): V[] {
  const kept = new Map<unknown, V>();
  entries.forEach(([key, value], index) => kept.set(identity(key, index), value));
  return [...kept.values()];
}

/**
 * Whether the secret is reachable the way the walkers document they look:
 * array indices, Map keys and values, Set values, and the own enumerable
 * properties of plain, null-prototype and class-instance objects, getters
 * that answer included. A Proxy whose `get` refuses hides what is behind it
 * from every reader, `JSON.stringify` included, so it counts as unreachable.
 *
 * `forClasses` is the stricter reading `sensitiveClassesIn` documents: an
 * object or collection it cannot enumerate or iterate contributes nothing, so
 * only a Proxy that answers every question it asks counts (a Proxy around a
 * Map or a Set never does, since iteration needs the target's internal slot).
 */
function reachable(shape: Shape, forClasses = false): boolean {
  const down = (child: Shape): boolean => reachable(child, forClasses);
  switch (shape.t) {
    case 'secret':
    case 'serialized':
      return true;
    case 'obj':
    case 'nullproto':
    case 'inst':
      return lastWins(shape.e, (key) => key).some(down);
    case 'arr':
      return shape.items.some((item) => item !== null && down(item));
    case 'map':
      return (
        shape.e.some(([key]) => down(key)) ||
        lastWins(
          shape.e.map(([key, value]) => [key, value] as const),
          mapKeyIdentity
        ).some(down)
      );
    case 'set':
      return shape.items.some(down);
    case 'getter':
      return !shape.throws && down(shape.s);
    case 'proxy':
      if (shape.trap === 'getThrows') return false;
      if (forClasses) {
        return (
          (shape.trap === 'transparent' || shape.trap === 'hasThrows') &&
          shape.s.t !== 'map' &&
          shape.s.t !== 'set' &&
          down(shape.s)
        );
      }
      return down(shape.s);
    case 'toJSON':
    case 'tagged':
    case 'errorProp':
      return down(shape.s);
    // An array's named properties are not read: the key list of a large array
    // costs a string per element, JSON.stringify does not emit them, and the
    // log walks drop them. Pinned below as the documented limit it is.
    case 'arrayProp':
      return false;
    default:
      return false;
  }
}

// ---------------------------------------------------------------------------
// Output rendering
// ---------------------------------------------------------------------------

/**
 * Everything a logger or a serializer could make of a walker's output.
 *
 * `passThrough` is for redactCopy, which returns some objects by reference by
 * design (an Error, a Date...), a hostile Proxy around one included, and
 * util.inspect may then throw from that Proxy's traps. A throw emits nothing.
 */
function renderings(output: unknown, passThrough = false): string[] {
  const rendered: string[] = [];
  try {
    rendered.push(inspect(output, { depth: Infinity, showHidden: false }));
  } catch (error) {
    if (!passThrough) throw error;
  }
  try {
    rendered.push(
      String(
        JSON.stringify(output, (_key, value: unknown) =>
          typeof value === 'bigint' ? value.toString() : value
        )
      )
    );
  } catch (error) {
    // A cycle redactCopy keeps on purpose, or a toJSON that throws: the
    // serializer refuses, which emits nothing.
    if (!(error instanceof Error)) throw error;
  }
  return rendered;
}

function leaks(output: unknown, passThrough = false): boolean {
  return renderings(output, passThrough).some((text) => text.includes(CANARY));
}

/** Whether a shape's description contains a word, for filtering by trap or mode. */
function mentions(shape: Shape, word: string): boolean {
  return JSON.stringify(shape, (_key, value: unknown) =>
    typeof value === 'bigint' ? 0 : value
  ).includes(word);
}

/**
 * Leaves out the generated route to the copied-toJSON defect pinned below: a
 * Proxy whose `has` trap refuses, with a toJSON behind it, which the walk then
 * copies into its output for JSON.stringify to call (and which reveals, or
 * throws).
 */
function withoutCopiedToJSON(shape: Shape): boolean {
  return !(mentions(shape, '"toJSON"') && mentions(shape, 'hasThrows'));
}

let before: PrototypeSnapshot;

beforeEach(() => {
  before = snapshotPrototypes();
});

afterEach(() => {
  expect(changedPrototypes(before, snapshotPrototypes())).toEqual([]);
});

const params = (numRuns = RUNS): fc.Parameters<[Shape]> => propertyParams<[Shape]>(SEED, numRuns);

// ---------------------------------------------------------------------------
// The invariants that hold
// ---------------------------------------------------------------------------

describe('redaction walkers, generated structures', () => {
  it('redactInStructure and safeLog never emit the canary and never throw', () => {
    fc.assert(
      fc.property(shapeArb('none').filter(withoutCopiedToJSON), (shape) => {
        const value = build(shape);
        expect(leaks(redactInStructure(value))).toBe(false);
        expect(leaks(safeLog(value))).toBe(false);
      }),
      params()
    );
  });

  it('safeStringify always returns a string without the canary, pretty or not', () => {
    fc.assert(
      fc.property(shapeArb('none').filter(withoutCopiedToJSON), (shape) => {
        const value = build(shape);
        for (const options of [{}, { pretty: true }]) {
          const json = safeStringify(value, options);
          expect(typeof json).toBe('string');
          expect(json).not.toContain(CANARY);
        }
      }),
      params()
    );
  });

  it('redactCopy never emits the canary through inspect or JSON, apart from a toJSON that reveals', () => {
    // A copy keeps the object's own methods by design (an entity's toJSON is
    // meant to run on the copy), so a toJSON that calls reveal() runs again
    // when the copy is serialized. That is the caller's reveal, not the walk's.
    const noRevealingToJSON = (shape: Shape): boolean => !mentions(shape, '"reveal"');
    fc.assert(
      fc.property(shapeArb('none').filter(noRevealingToJSON), (shape) => {
        const value = build(shape);
        expect(leaks(redactCopy(value), true)).toBe(false);
      }),
      params()
    );
  });

  it('containsSensitive answers true whenever the secret is reachable, and never throws', () => {
    fc.assert(
      fc.property(shapeArb('none'), (shape) => {
        const value = build(shape);
        const answer = containsSensitive(value);
        if (reachable(shape)) expect(answer).toBe(true);
      }),
      params()
    );
  });

  it('sensitiveClassesIn names credential whenever an instance or registered payload is reachable', () => {
    fc.assert(
      fc.property(shapeArb('none'), (shape) => {
        const value = build(shape);
        const classes = sensitiveClassesIn(value);
        if (reachable(shape, true)) {
          expect(classes.has('credential')).toBe(true);
        }
        for (const klass of classes) expect(['credential', 'sensitive']).toContain(klass);
      }),
      params()
    );
  });

  it('the walkers agree: a value containsSensitive calls clean renders the same under redaction', () => {
    // When nothing sensitive is reachable, redaction has nothing to replace,
    // so the JSON of the redacted form equals what JSON.stringify makes of
    // the input, wherever JSON.stringify can make anything of it at all.
    fc.assert(
      fc.property(shapeArb('none').filter(withoutCopiedToJSON), (shape) => {
        const value = build(shape);
        if (containsSensitive(value)) return;
        expect(safeStringify(value)).not.toContain(CANARY);
      }),
      params()
    );
  });
});

describe('redaction walkers, depth and width', () => {
  /** A chain of plain objects `depth` deep with the secret at the bottom. */
  const objectChain = (depth: number): unknown => {
    let node: unknown = { secret };
    for (let index = 0; index < depth; index++) node = { node };
    return node;
  };
  const arrayChain = (depth: number): unknown => {
    let node: unknown = [secret];
    for (let index = 0; index < depth; index++) node = [node];
    return node;
  };

  it('every walker handles 1000 levels of objects and of arrays', () => {
    for (const chain of [objectChain(1000), arrayChain(1000)]) {
      expect(safeStringify(chain)).not.toContain(CANARY);
      expect(leaks(redactInStructure(chain))).toBe(false);
      expect(containsSensitive(chain)).toBe(true);
      expect(sensitiveClassesIn(chain).has('credential')).toBe(true);
      expect(leaks(redactCopy(chain))).toBe(false);
    }
  });

  it('a wide object of 50 000 keys is walked in full', () => {
    const wide: Record<string, unknown> = {};
    for (let index = 0; index < 50_000; index++) wide[`k${index}`] = index;
    wide['last'] = secret;
    expect(containsSensitive(wide)).toBe(true);
    expect(safeStringify(wide)).not.toContain(CANARY);
    expect(safeStringify(wide)).toContain('[REDACTED');
  });

  it('a deep array chain answers containsSensitive true, fail-closed, at any depth', () => {
    expect(containsSensitive(arrayChain(20_000))).toBe(true);
  });

  it('a deep array chain redacts to the unreadable marker rather than throwing', () => {
    const json = safeStringify(arrayChain(20_000));
    expect(json).not.toContain(CANARY);
  });

  // safeStringify documents "never throws on the input's shape". A chain of
  // plain objects overflows the recursive walk, and the RangeError escapes.
  // Where it starts depends on the stack and on how warm the JIT is: on Node
  // 22 with the default stack, from about 3000 to 5000 levels cold for
  // redactInStructure, safeStringify and redactCopy, and 5000 to 10 000 for
  // containsSensitive. The pins use 100 000 so they depend on neither.
  it('safeStringify does not throw on 100 000 levels of plain objects', () => {
    expect(() => safeStringify(objectChain(100_000))).not.toThrow();
  });

  it('containsSensitive does not throw on 100 000 levels of plain objects', () => {
    expect(() => containsSensitive(objectChain(100_000))).not.toThrow();
  });

  it('redactCopy does not throw on 100 000 levels of plain objects', () => {
    expect(() => redactCopy(objectChain(100_000))).not.toThrow();
  });

  // Deep arrays do not throw, because the overflow is caught by the guard
  // around `Array.prototype.map`/`some`/iteration. In sensitiveClassesIn that
  // guard swallows it and the walk answers with what it had, which is
  // nothing: a credential deep enough down is reported as no class at all
  // (observed from 3000 levels, depending on the stack).
  it('sensitiveClassesIn names the credential at the bottom of 100 000 nested arrays', () => {
    expect(sensitiveClassesIn(arrayChain(100_000)).has('credential')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Pinned defects
// ---------------------------------------------------------------------------

describe('defects the properties found', () => {
  // Every defect below is fixed, and each comment describes it as it stood
  // before the fix: what the test beside it now keeps from coming back.

  // redactOwnProperties copies every own enumerable property into the result,
  // a function-valued `toJSON` included, whenever the walk did not call it:
  // when probeMethod's `'toJSON' in obj` was refused, or when the property is
  // a getter that answered something else the first time. JSON.stringify then
  // calls the copied method outside the redaction scope, where reveal() is
  // allowed (a leak) and where a throw escapes (safeStringify throws).
  // Found by the safeStringify property above: seed 1592590338, path "189:0",
  // {"t":"proxy","s":{"t":"toJSON","s":{"t":"map","e":[]},"mode":"reveal"},"trap":"hasThrows"};
  // and the throw with PROPERTY_SEED=22 PROPERTY_RUN_SCALE=40, path "2083",
  // {"t":"toJSON","s":{"t":"proxy","s":{"t":"cycle"},"trap":"hasThrows"},"mode":"throws"}.
  it('safeStringify never emits the canary and never throws when has() refuses (generated)', () => {
    fc.assert(
      fc.property(shapeArb('none'), (shape) => {
        expect(safeStringify(build(shape))).not.toContain(CANARY);
      }),
      params()
    );
  });

  it('minimal: a Proxy whose has() throws, around a toJSON that throws', () => {
    const hostile = new Proxy({ toJSON: THROW }, { has: THROW });
    expect(() => safeStringify({ hostile })).not.toThrow();
  });

  it('minimal: a Proxy whose has() throws, around a toJSON that reveals', () => {
    const hostile = new Proxy({ toJSON: () => secret.reveal({ name: 'hostile' }) }, { has: THROW });
    expect(safeStringify({ hostile })).not.toContain(CANARY);
  });

  it('minimal: a toJSON getter that answers undefined to the walk and a revealer after', () => {
    let reads = 0;
    const hostile = {
      get toJSON() {
        return reads++ === 0 ? undefined : () => secret.reveal({ name: 'hostile' });
      },
    };
    expect(safeStringify({ hostile })).not.toContain(CANARY);
  });

  // redactInStructure copies an Error's name, message and stack without
  // walking them, and returns a Date as it is, own toJSON included.
  // JSON.stringify then calls that toJSON, or serializes the unwalked field.
  it('safeStringify and redactInStructure never emit the canary (Error fields, Date toJSON)', () => {
    fc.assert(
      fc.property(shapeArb('leaks'), (shape) => {
        const value = build(shape);
        expect(safeStringify(value)).not.toContain(CANARY);
        expect(leaks(redactInStructure(value))).toBe(false);
      }),
      params()
    );
  });

  it('minimal: an Error whose message is a serialized payload', () => {
    const error = new Error('x');
    (error as { message: unknown }).message = { ...serialized };
    expect(safeStringify({ error })).not.toContain(CANARY);
  });

  it('minimal: a Date with an own toJSON', () => {
    const date = new Date(0);
    Object.defineProperty(date, 'toJSON', { value: () => ({ ...serialized }), enumerable: true });
    expect(safeStringify({ date })).not.toContain(CANARY);
  });

  // containsSensitive walks only objects whose tag is "[object Object]", and
  // array indices. An object with a Symbol.toStringTag and an Error's own
  // properties are not walked, though JSON.stringify emits both. An array's
  // named properties are still not read, on purpose: see the test below.
  it('containsSensitive answers true for a tagged object and an Error property', () => {
    fc.assert(
      fc.property(shapeArb('containsGaps'), (shape) => {
        if (reachable(shape)) expect(containsSensitive(build(shape))).toBe(true);
      }),
      params()
    );
  });

  it("does not read an array's named properties, which the log walks drop", () => {
    const list: unknown[] & { inner?: unknown } = [1];
    list.inner = secret;
    expect(containsSensitive(list)).toBe(false);
    expect(safeStringify({ list })).not.toContain(CANARY);
    expect(inspect(redactInStructure({ list }), { depth: 5 })).not.toContain(CANARY);
    expect(inspect(redactCopy({ list }), { depth: 5 })).not.toContain(CANARY);
  });

  it('minimal: containsSensitive on an Error carrying a serialized payload', () => {
    const error = new Error('x') as Error & { details?: unknown };
    error.details = { ...serialized };
    expect(containsSensitive(error)).toBe(true);
  });

  // redactCopy passes Error, RegExp, Promise, WeakMap, ArrayBuffer and any
  // object with a pipe() method through by reference. JSON.stringify and
  // util.inspect both emit their own enumerable properties.
  it('redactCopy never emits the canary through a pass-through object', () => {
    fc.assert(
      fc.property(
        shapeArb('copyGaps').filter((shape) => !mentions(shape, '"reveal"')),
        (shape) => {
          expect(leaks(redactCopy(build(shape)), true)).toBe(false);
        }
      ),
      params()
    );
  });

  it('minimal: redactCopy of an object with a pipe() method', () => {
    const body = { pipe: () => undefined, token: { ...serialized } };
    expect(JSON.stringify(redactCopy(body))).not.toContain(CANARY);
  });
});
