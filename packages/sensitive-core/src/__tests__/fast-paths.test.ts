/**
 * The shortcuts the hot paths take, each pinned at the case where the shortcut
 * and the general path could disagree.
 *
 * Every one of these was found by breaking the shortcut and watching the rest
 * of the suite stay green: the general behaviour is pinned elsewhere, and what
 * is pinned here is the boundary a shortcut has, such as the class a lookup
 * may remember or the size at which a list becomes a set.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ExpiredSensitiveValueError,
  RevealLimitExceededError,
  SensitiveString,
  type RevealContext,
  type SensitivityClass,
  type SensitivityPolicy,
} from '../index.js';
import { compileClassification } from '../entry/classification.js';
import {
  containsSensitive,
  redactCopy,
  redactInStructure,
  safeStringify,
  sensitiveClassesIn,
} from '../entry/redact.js';
import { checkClassifiedFieldsWrapped, wrapSensitiveByClassification } from '../entry/wrap.js';
import {
  createSensitive,
  defineGuard,
  guardsOf,
  type GuardKind,
  type GuardSpec,
  type WireFields,
} from '@platform-sec/sensitive-string-lite';
import { budgetGuard } from '@platform-sec/sensitive-string-lite/budget';
import { ttlGuardKind } from '@platform-sec/sensitive-string-lite/ttl';
import { resetPolicies } from '../testing.js';

const CANARY = 'LEAKED_SECRET_fast_paths_41c7d2';
const CTX: RevealContext = { name: 'fast-paths', reason: 'test' };

const marker = (tag: string) => (): string => `[${tag}]`;

function policy(tag: string): SensitivityPolicy {
  return { name: 'sensitive', redact: marker(tag) };
}

afterEach(() => {
  resetPolicies();
});

describe('the binding a class resolves to', () => {
  it('is read from the chain as it stands for a subclass that is not bound itself', () => {
    const First = createSensitive({ policies: { sensitive: policy('first') } });
    const Second = createSensitive({ policies: { sensitive: policy('second') } });

    // Not bound: it takes the binding of the nearest bound class above it,
    // which is a fact about its prototype chain and not about the class.
    class Sub extends First {}

    const before = new Sub(CANARY, 'sensitive');
    expect(String(before)).toBe('[first]');

    // Built again, so a remembered answer for `Sub` would be the one used.
    expect(String(new Sub(CANARY, 'sensitive'))).toBe('[first]');

    Object.setPrototypeOf(Sub, Second);
    Object.setPrototypeOf(Sub.prototype, Second.prototype);

    const after = new Sub(CANARY, 'sensitive');

    expect(String(after)).toBe('[second]');
    expect(JSON.stringify({ after })).toBe('{"after":"[second]"}');
    expect(String(after)).not.toContain(CANARY);
    // The value built before keeps the binding it was built under.
    expect(String(before)).toBe('[first]');
  });

  it('is each class its own when values of two bound classes are built in turn', () => {
    const First = createSensitive({ policies: { sensitive: policy('first') } });
    const Second = createSensitive({ policies: { sensitive: policy('second') } });
    const rendered: string[] = [];

    for (let round = 0; round < 3; round++) {
      rendered.push(
        String(new First(CANARY, 'sensitive')),
        String(new Second(CANARY, 'sensitive')),
        String(new SensitiveString(CANARY, 'sensitive'))
      );
    }

    expect(rendered).toEqual([
      '[first]',
      '[second]',
      '[REDACTED:sensitive]',
      '[first]',
      '[second]',
      '[REDACTED:sensitive]',
      '[first]',
      '[second]',
      '[REDACTED:sensitive]',
    ]);
    expect(rendered.join('')).not.toContain(CANARY);
  });
});

describe('the states a derivative of many values holds', () => {
  // More sources than a derivation searches as a list, so the last of them are
  // collected through the set it switches to.
  const COUNT = 12;

  function parts(): SensitiveString[] {
    return Array.from(
      { length: COUNT },
      (_, index) =>
        new SensitiveString(`${CANARY}_${index}`, 'sensitive', `part_${index}`, { maxReveals: 100 })
    );
  }

  /** One value of all of them, built a `concat()` at a time. */
  function join(
    values: readonly SensitiveString<SensitivityClass>[]
  ): SensitiveString<SensitivityClass> {
    const [head, ...rest] = values as [
      SensitiveString<SensitivityClass>,
      ...SensitiveString<SensitivityClass>[],
    ];

    return rest.reduce((joined, value) => joined.concat(value), head);
  }

  it('charges each of them once per read, however many times the value holds it', () => {
    const sources = parts();
    const joined = join(sources);
    // Both operands hold all twelve states, so every state is met twice.
    const doubled = joined.concat(joined);
    const before = sources.map((source) => source.revealCount);

    const revealed = doubled.reveal();

    expect(revealed.length).toBe(joined.reveal().length * 2);
    // One for `doubled.reveal()` and one for the `joined.reveal()` above.
    expect(sources.map((source) => source.revealCount)).toEqual(before.map((count) => count + 2));
    expect(String(doubled)).not.toContain(CANARY);
  });

  it('charges each of them once when the shared states arrive in a different order', () => {
    const sources = parts();
    const forward = join(sources);
    const backward = join([...sources].reverse());
    const both = forward.concat(backward);
    const before = sources.map((source) => source.revealCount);

    both.reveal();

    expect(sources.map((source) => source.revealCount)).toEqual(before.map((count) => count + 1));
    expect(both.revealsRemaining).toBe(100 - Math.max(...before) - 1);
  });

  it('is exhausted through any one of them', () => {
    const sources = parts();
    const last = new SensitiveString(`${CANARY}_last`, 'sensitive', 'last', { maxReveals: 3 });
    // `last` is the thirteenth state, met after the switch to the set.
    const joined = join([...sources, last]);

    // The `concat()` read it once.
    expect(last.revealsRemaining).toBe(2);
    joined.reveal();
    joined.reveal();
    expect(joined.isExhausted()).toBe(true);
    expect(() => joined.reveal()).toThrow(RevealLimitExceededError);
  });
});

describe("a caller's guard kind on the wire", () => {
  interface Seen {
    receivers: unknown[];
    decoded: WireFields[];
  }

  /**
   * A kind whose guards carry a tag and refuse nothing, written to the first
   * of its fields as a list of the tags. It records what each hook was called
   * on and what `decode()` was handed.
   */
  function tagKind(
    name: string,
    fields: [string, ...string[]]
  ): { kind: GuardKind; seen: Seen; guard: (tag: string) => GuardSpec } {
    const tags = new WeakMap<object, string>();
    const seen: Seen = { receivers: [], decoded: [] };
    const guard = (tag: string): GuardSpec =>
      defineGuard('custom', name, (handle) => {
        tags.set(handle, tag);
        return { check() {} };
      });
    const kind: GuardKind = {
      kind: name,
      fields,
      policyFields: [],
      shape: (specs) => specs,
      encode(guards) {
        seen.receivers.push(this);
        return { [fields[0]]: guards.map((handle) => tags.get(handle)) };
      },
      decode(wire) {
        seen.receivers.push(this);
        seen.decoded.push(wire);
        return (wire[fields[0]] as string[]).map(guard);
      },
    };

    return { kind, seen, guard };
  }

  it('has encode() and decode() called on the kind object', () => {
    const { kind, seen, guard } = tagKind('stamp', ['stamps']);
    const Stamped = createSensitive({ kinds: [kind] });
    const value = new Stamped(CANARY, 'sensitive', 'token', { guards: [guard('a')] });

    const wire = value.serialize(CTX);
    const rebuilt = Stamped.deserialize(wire);

    expect(seen.decoded).toHaveLength(1);
    // At least one `encode()` and the one `decode()`, each on the kind itself:
    // the package's own kinds are called as plain functions, a caller's never.
    expect(seen.receivers.length).toBeGreaterThanOrEqual(2);
    expect(seen.receivers.every((receiver) => receiver === kind)).toBe(true);
    expect(rebuilt.reveal(CTX)).toBe(CANARY);
    expect(JSON.stringify(seen.decoded)).not.toContain(CANARY);
  });

  it('hands decode() the fields the payload has, and calls no kind that has none', () => {
    const first = tagKind('first', ['firstTags', 'firstNote']);
    const second = tagKind('second', ['secondTags']);
    const Both = createSensitive({ kinds: [first.kind, second.kind] });
    const value = new Both(CANARY, 'sensitive', 'token', { guards: [first.guard('a')] });

    const wire = value.serialize(CTX);

    expect(Object.keys(wire)).toContain('firstTags');
    expect(Object.keys(wire)).not.toContain('secondTags');

    Both.deserialize(wire);

    // One kind's field in the payload is not every kind's: a field the payload
    // lacks is absent from what `decode()` is given, not there as `undefined`.
    expect(first.seen.decoded.map((fields) => Object.keys(fields))).toEqual([['firstTags']]);
    expect(second.seen.decoded).toEqual([]);
    expect(JSON.stringify(first.seen.decoded)).not.toContain(CANARY);
  });
});

describe('a walk over an object with getters', () => {
  /**
   * `nested` comes first and holds a protected value behind a getter; `sibling`
   * is a getter beside it. Each getter records that it ran.
   */
  function recording(): { root: object; reads: string[] } {
    const reads: string[] = [];
    const nested = {
      get inner(): SensitiveString<'credential'> {
        reads.push('nested.inner');
        return new SensitiveString(CANARY, 'credential', 'inner');
      },
    };
    const root = {
      nested,
      get sibling(): string {
        reads.push('sibling');
        return 'plain';
      },
    };

    return { root, reads };
  }

  // Every property of an object is read before the walk descends into the
  // first of them, so a getter runs before anything a sibling holds does.
  it.each<[string, (root: object) => unknown]>([
    ['redactInStructure', (root) => redactInStructure(root)],
    ['redactCopy', (root) => redactCopy(root)],
    ['containsSensitive', (root) => containsSensitive(root)],
    ['sensitiveClassesIn', (root) => [...sensitiveClassesIn(root)]],
  ])('%s reads an object whole before it walks into a property', (_name, walk) => {
    const { root, reads } = recording();

    const result = walk(root);

    expect(reads).toEqual(['sibling', 'nested.inner']);
    expect(JSON.stringify(result)).not.toContain(CANARY);
  });
});

describe('classification of a leaf inside an array', () => {
  const spec = { fields: { token: 'credential' }, fallback: 'plain' } as const;

  it('finds the nearest key in fields, after the path and the path without indices', () => {
    // The leaf is `rows.0.token`, also known as `rows.token` and as `token`:
    // the spec names only the last of the three.
    const wrapped = wrapSensitiveByClassification({ rows: [{ token: CANARY, note: 'n' }] }, spec);
    const row = wrapped.rows[0] as unknown as { token: SensitiveString; note: string };

    expect(row.token).toBeInstanceOf(SensitiveString);
    expect(row.token.klass).toBe('credential');
    expect(row.note).toBe('n');
    expect(JSON.stringify(wrapped)).not.toContain(CANARY);
  });

  it('reports the same leaf while it is still a string, and nothing once it is wrapped', () => {
    const payload = { rows: [{ token: CANARY, attempts: 3, note: 'n' }] };

    expect(checkClassifiedFieldsWrapped(payload, spec)).toEqual({
      allWrapped: false,
      unwrappedPaths: ['rows.0.token'],
    });
    expect(
      checkClassifiedFieldsWrapped(wrapSensitiveByClassification(payload, spec), spec)
    ).toEqual({ allWrapped: true, unwrappedPaths: [] });
  });
});

describe('a facade member read from its entry module at load', () => {
  it('is the operation of its own name, where substring() and slice() part ways', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'token');

    // Swapped bounds and a negative index are where the two string methods
    // disagree, so each member is told from the other.
    expect(value.substring(9, 3).reveal(CTX)).toBe(CANARY.substring(9, 3));
    expect(value.slice(9, 3).reveal(CTX)).toBe('');
    expect(value.slice(-6).reveal(CTX)).toBe(CANARY.slice(-6));
    expect(value.substring(-6).reveal(CTX)).toBe(CANARY);
    expect(String(value.substring(9, 3))).not.toContain(CANARY.substring(9, 3));
  });
});

describe('a refused toJSON that is not the last key', () => {
  // The walk reads keys and values as two lists and skips the omitted
  // `toJSON`: every other key must keep its own value, wherever it stands.
  it('keeps every other key with its own value', () => {
    const payload = {
      toJSON(): never {
        throw new Error('[test] toJSON refused');
      },
      KNOWN: 'known',
      token: new SensitiveString(CANARY, 'credential'),
      count: 3,
    };

    expect(redactInStructure(payload)).toEqual({
      KNOWN: 'known',
      token: '[REDACTED:credential]',
      count: 3,
    });
    expect(safeStringify(payload)).toBe(
      '{"KNOWN":"known","token":"[REDACTED:credential]","count":3}'
    );
  });
});

describe('the order classify() tries names and rules in', () => {
  const spec = {
    rules: [
      { pattern: /^password$/, klass: 'credential' as const },
      { pattern: /pass/, klass: 'sensitive' as const },
    ],
  };

  it('tries every name against the first rule before any name against the second', () => {
    // The path matches only the second rule, its leaf key the first.
    expect(compileClassification(spec).classify('db.password', ['password'])).toBe('credential');
  });

  it('wraps a nested leaf under the first rule its leaf key matches', () => {
    const wrapped = wrapSensitiveByClassification({ db: { password: CANARY } }, spec);
    const leaf = (wrapped.db as unknown as { password: SensitiveString }).password;

    expect(leaf).toBeInstanceOf(SensitiveString);
    expect(leaf.klass).toBe('credential');
    expect(JSON.stringify(wrapped)).not.toContain(CANARY);
  });

  it('reads aliases that are not an array as it always did, by iterating them', () => {
    const compiled = compileClassification({
      rules: [{ pattern: /^x/, klass: 'credential' as const }],
    });
    const untyped = (aliases: unknown): readonly string[] => aliases as readonly string[];

    expect(compiled.classify('zzz', untyped(new Set(['xq'])))).toBe('credential');
    expect(() => compiled.classify('zzz', untyped(null))).toThrow(TypeError);
  });
});

describe('a derivative of one source checks grouped guards as its source does', () => {
  // A value with no run per kind checks each grouped guard alone, so a
  // derivative that lost its source's runs would answer for one guard at a
  // time: the wrong refusal, and a source's onExpire never fired.
  afterEach(() => {
    vi.useRealTimers();
  });

  it('reports the lifetime limit ahead of the rate limit through a substring', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'two-budgets', {
      guards: [
        budgetGuard({ revealWindow: 60_000, maxRevealsPerWindow: 1 }),
        budgetGuard({ maxReveals: 1 }),
      ],
    });
    // The substring reads the value once, which spends both budgets.
    const part = value.substring(0, 5, CTX);

    expect(() => part.reveal(CTX)).toThrow(RevealLimitExceededError);
    expect(() => value.reveal(CTX)).toThrow(RevealLimitExceededError);
    expect(String(part)).not.toContain(CANARY.slice(0, 5));
  });

  it('reports the earliest deadline and notifies every source through a substring', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));

    const fired: string[] = [];
    const late = new SensitiveString(CANARY, 'sensitive', 'late', {
      ttl: 120_000,
      onExpire: () => fired.push('late'),
    });
    const early = new SensitiveString('tail', 'sensitive', 'early', {
      ttl: 60_000,
      onExpire: () => fired.push('early'),
    });
    const part = late.concat(early, CTX).substring(0, 5, CTX);

    vi.setSystemTime(new Date(Date.now() + 180_000));

    let refusal: unknown;
    try {
      part.reveal(CTX);
    } catch (error) {
      refusal = error;
    }

    expect(refusal).toBeInstanceOf(ExpiredSensitiveValueError);
    expect((refusal as ExpiredSensitiveValueError).expiredAt.getTime()).toBe(
      early.expiresAt!.getTime()
    );
    expect(fired.sort()).toEqual(['early', 'late']);
  });
});

describe('a class with two kinds that shape', () => {
  it('asks every kind, the second included, and calls a caller shape() on its kind', () => {
    const receivers: unknown[] = [];
    const stamp = (): GuardSpec => defineGuard('custom', 'stamp', () => ({ check() {} }));
    const kind: GuardKind = {
      kind: 'stamp',
      fields: ['stamps'],
      policyFields: [],
      // Adds one stamp to a value that has none.
      shape(specs) {
        receivers.push(this);
        return specs.length === 0 ? [stamp()] : specs;
      },
      encode: (guards) => ({ stamps: guards.length }),
      decode: () => [],
    };
    const Both = createSensitive({
      kinds: [ttlGuardKind, kind],
      policies: {
        sensitive: { name: 'sensitive', redact: () => '[R]', defaultTtl: 60_000 } as never,
      },
    });

    const value = new Both(CANARY, 'sensitive', 'both');

    expect(guardsOf(value).map((entry) => entry.guard.kind)).toEqual(['ttl', 'stamp']);
    expect(receivers.length).toBeGreaterThan(0);
    expect(receivers.every((receiver) => receiver === kind)).toBe(true);
    expect(String(value)).not.toContain(CANARY);
  });
});
