/**
 * The package's own constraints as guards.
 *
 * Step 2a of the split moves each built-in check out of the gate into a guard
 * of a reserved kind, with a kind that gives it its wire form. What these pin
 * is what the move must not change and what it adds: a built-in guard still
 * runs ahead of every other guard in its slot, across every state of a
 * derivative, as the inline check did; its kind name is the package's alone;
 * `SensitiveString` builds it from today's options; and a class from
 * `createSensitive()` gets it from the same option, sends it only through the
 * package's kind, and can be given it as a spec.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  budgetGuard,
  budgetKind,
  createSensitive,
  isExhausted,
  RevealLimitExceededError,
  RevealRateLimitError,
  revealsRemaining,
  defineGuard,
  DestinationRestrictedError,
  EnvironmentRestrictedError,
  environmentGuard,
  environmentKind,
  resetEnvironmentInfo,
  setEnvironmentInfo,
  UnserializableRestrictionError,
  UnshareableConstraintError,
  destinationGuard,
  destinationKind,
  toWorkerPayload,
  UnknownWireFieldError,
  workerFor,
  GuardRefusal,
  guardsOf,
  releaseGuard,
  releaseKind,
  SensitiveString,
  UnreleasedSensitiveValueError,
  UnserializableGuardError,
  type GuardKind,
  type GuardSlot,
  type RevealContext,
} from '../index.js';
// Internal: the construction point every derivation routes through.
import { deriveSensitiveString } from '../sensitive-string.js';

const CANARY = 'LEAKED_SECRET_builtin_guards_5e02aa';
const NEVER = new Promise<boolean>(() => undefined);

class TestRefusal extends GuardRefusal {
  override readonly name = 'TestRefusal';
  override readonly code = 'test-refusal';

  constructor(override readonly slot: GuardSlot) {
    super(`refused in ${slot}`);
  }
}

const refusing = (slot: GuardSlot, kind: string) =>
  defineGuard(slot, kind, () => ({
    check() {
      throw new TestRefusal(slot);
    },
  }));

function caught(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected a throw');
}

describe('the reserved kinds', () => {
  it.each(['revocation', 'ttl', 'environment', 'destination', 'release', 'budget'])(
    'refuses defineGuard() a built-in kind: %s',
    (kind) => {
      expect(() => defineGuard('custom', kind, () => ({ check() {} }))).toThrow(
        `'${kind}' is the kind of one of the package's own guards`
      );
    }
  );

  it("refuses a kind object of a reserved name that is not the package's", () => {
    const forged: GuardKind = { ...releaseKind };

    expect(() => createSensitive({ kinds: [forged] })).toThrow(
      "'release' is the kind of one of the package's own guards"
    );
    expect(() => createSensitive({ kinds: [releaseKind] })).not.toThrow();
  });
});

describe('release', () => {
  it('lists the guard releasedBy builds, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', { releasedBy: NEVER });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['release', 'release', true],
    ]);
  });

  it('runs ahead of a caller guard in its slot, on the value itself', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', {
      guards: [refusing('release', 'mine')],
      releasedBy: NEVER,
    });

    expect(caught(() => value.reveal())).toBeInstanceOf(UnreleasedSensitiveValueError);
  });

  it('runs ahead of a caller guard in its slot across the states of a derivative', () => {
    const first = new SensitiveString('a', 'sensitive', 'a', {
      guards: [refusing('release', 'mine')],
    });
    const second = new SensitiveString('b', 'sensitive', 'b', { releasedBy: NEVER });

    // Neither source can be read to build the derivative through the public
    // API, so it is built with the construction point every derivation uses.
    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [first, second]);

    // The caller's guard belongs to the first state and the built-in one to the
    // second; the built-in one still answers, as the inline check did.
    expect(caught(() => derived.reveal(undefined))).toBeInstanceOf(UnreleasedSensitiveValueError);
  });

  it('refuses an exposing read while pending, and passes a comparison', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', { releasedBy: NEVER });

    const error = caught(() => value.reveal());

    expect(error).toMatchObject({
      constructor: UnreleasedSensitiveValueError,
      status: 'pending',
      slot: 'release',
      label: 'r',
    });
    expect((error as Error).message).not.toContain(CANARY);
    expect(value.equals(CANARY)).toBe(true);
  });

  it('passes a renewal while pending', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', {
      ttl: 60_000,
      releasedBy: NEVER,
    });

    expect(() => value.renew(120_000)).not.toThrow();
  });

  it('refuses a releasedBy that is not a promise, at construction', () => {
    expect(
      () => new SensitiveString(CANARY, 'sensitive', 'r', { releasedBy: true as never })
    ).toThrow(/releasedBy must be a promise of a boolean, received boolean/);
    expect(() => releaseGuard(false as never)).toThrow(/received boolean/);
  });

  it('gives each value built from one spec its own guard', async () => {
    let settle: (answer: boolean) => void = () => undefined;
    const verification = new Promise<boolean>((resolve) => {
      settle = resolve;
    });
    const spec = releaseGuard(verification);
    const Bound = createSensitive({ kinds: [releaseKind] });
    const one = new Bound('one', 'sensitive', 'one', { guards: [spec] });
    const two = new Bound('two', 'sensitive', 'two', { guards: [spec] });

    expect(guardsOf(one)[0]?.guard).not.toBe(guardsOf(two)[0]?.guard);

    settle(true);
    await verification;
    await Promise.resolve();

    expect(one.reveal(undefined)).toBe('one');
    expect(two.reveal(undefined)).toBe('two');
  });

  it('drops a released guard from the wire, through the facade', async () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', {
      releasedBy: Promise.resolve(true),
    });
    await Promise.resolve();
    await Promise.resolve();

    expect(value.serialize()).toEqual({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'r',
    });
  });

  it('refuses the wire in a class not given the release kind', async () => {
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 'r', { releasedBy: Promise.resolve(true) });
    await Promise.resolve();
    await Promise.resolve();

    expect(value.reveal(undefined)).toBe(CANARY);
    expect(caught(() => value.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['release'],
    });
  });

  it('drops it from the wire in a class given the release kind', async () => {
    const Bound = createSensitive({ kinds: [releaseKind] });
    const value = new Bound(CANARY, 'sensitive', 'r', {
      guards: [releaseGuard(Promise.resolve(true))],
    });
    await Promise.resolve();
    await Promise.resolve();

    expect(value.serialize(undefined)).not.toHaveProperty('releasedBy');
    expect(value.serialize(undefined).value).toBe(CANARY);
  });
});

describe('destination', () => {
  const toward = (host: string): RevealContext => ({ name: 'test', tags: { host } });
  const binding = { hosts: ['api.example.com'] };

  it('lists the guard destinations builds, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'credential', 'd', { destinations: binding });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['destination', 'destination', true],
    ]);
  });

  it('runs ahead of a caller guard in its slot across the states of a derivative', () => {
    const first = new SensitiveString('a', 'sensitive', 'a', {
      guards: [refusing('destination', 'mine')],
    });
    const second = new SensitiveString('b', 'sensitive', 'b', { destinations: binding });
    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [first, second]);

    expect(caught(() => derived.reveal(toward('evil.example.com')))).toBeInstanceOf(
      DestinationRestrictedError
    );
  });

  it('passes a comparison and a renewal, which send the value nowhere', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'd', {
      ttl: 60_000,
      destinations: binding,
    });

    expect(value.equals(CANARY)).toBe(true);
    expect(() => value.renew(120_000)).not.toThrow();
  });

  it('refuses a kind of its own that claims the destinations field', () => {
    const mine: GuardKind = {
      kind: 'my-bindings',
      fields: ['destinations'],
      policyFields: [],
      shape: (specs) => specs,
      encode: () => 'drop',
      decode: () => [],
    };

    expect(() => createSensitive({ kinds: [mine] })).toThrow(
      "claims the wire field 'destinations', which belongs to the package's 'destination' kind"
    );
  });

  it('validates the bindings when the spec is made', () => {
    expect(() => destinationGuard([])).toThrow(RangeError);
    expect(() => destinationGuard({ hosts: ['https://api.example.com/'] })).toThrow(RangeError);
    expect(() => destinationGuard(undefined as never)).toThrow(TypeError);
  });

  it('refuses the wire in a class not given the destination kind, both ways', () => {
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'credential', 'd', { destinations: binding });

    expect(caught(() => value.serialize(toward('api.example.com')))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['destination'],
    });

    const wire = new SensitiveString(CANARY, 'credential', 'd', {
      destinations: binding,
    }).serialize(toward('api.example.com'));
    const error = caught(() => Bound.deserialize(wire));

    expect(error).toMatchObject({
      constructor: UnknownWireFieldError,
      fields: ['destinations'],
      packageKinds: ['destination'],
    });
    expect((error as Error).message).toMatch(
      /destinationKind from '@platform-sec\/sensitive-string-core'/
    );
    expect((error as Error).message).not.toContain(CANARY);
  });

  it('carries the binding across the wire in a class given the destination kind', () => {
    const Bound = createSensitive({ kinds: [destinationKind] });
    const value = new Bound(CANARY, 'credential', 'd', { guards: [destinationGuard(binding)] });

    const wire = value.serialize(toward('api.example.com'));
    const received = Bound.deserialize(wire);

    expect(wire.destinations).toEqual([{ hosts: ['api.example.com'] }]);
    expect(received.reveal(toward('api.example.com'))).toBe(CANARY);
    expect(() => received.reveal(toward('evil.example.com'))).toThrow(DestinationRestrictedError);
    expect(received.equals(CANARY, undefined)).toBe(true);
  });

  it('carries every binding of a derivative, in adoption order', () => {
    const a = new SensitiveString('a', 'sensitive', 'a', { destinations: { sinks: ['log'] } });
    const b = new SensitiveString('b', 'sensitive', 'b', { destinations: binding });
    const ctx: RevealContext = { name: 'test', tags: { sink: 'log', host: 'api.example.com' } };

    expect(a.concat(b, ctx).serialize(ctx).destinations).toEqual([
      { sinks: ['log'] },
      { hosts: ['api.example.com'] },
    ]);
  });

  it('carries the binding through a worker handoff', () => {
    const Bound = createSensitive({ kinds: [destinationKind] });
    const value = new Bound(CANARY, 'credential', 'd', { destinations: binding });

    const payload = toWorkerPayload({ token: value }, { context: toward('api.example.com') });
    const { values } = workerFor(Bound).fromWorkerPayload<{ token: typeof value }>(payload);

    expect(() => values.token.reveal(toward('evil.example.com'))).toThrow(
      DestinationRestrictedError
    );
  });
});

describe('environment', () => {
  const euOnly = { allowedRegions: ['eu-west-1'] };

  afterEach(() => {
    resetEnvironmentInfo();
  });

  function declare(region: string): void {
    resetEnvironmentInfo();
    setEnvironmentInfo({ environment: 'production', region });
  }

  it('lists the guard restrictions builds, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'e', { restrictions: euOnly });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['environment', 'environment', true],
    ]);
  });

  it('refuses a read, a comparison and a renewal where it may not be read', () => {
    declare('us-east-1');
    const value = new SensitiveString(CANARY, 'sensitive', 'e', {
      ttl: 60_000,
      restrictions: euOnly,
    });

    expect(() => value.reveal()).toThrow(EnvironmentRestrictedError);
    expect(() => value.equals(CANARY)).toThrow(EnvironmentRestrictedError);
    expect(() => value.renew(120_000)).toThrow(EnvironmentRestrictedError);

    declare('eu-west-1');
    expect(value.reveal()).toBe(CANARY);
  });

  it('runs ahead of a caller guard in its slot across the states of a derivative', () => {
    declare('us-east-1');
    const first = new SensitiveString('a', 'sensitive', 'a', {
      guards: [refusing('environment', 'mine')],
    });
    const second = new SensitiveString('b', 'sensitive', 'b', { restrictions: euOnly });
    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [first, second]);

    expect(caught(() => derived.reveal(undefined))).toBeInstanceOf(EnvironmentRestrictedError);
  });

  it('carries every restriction set of a derivative, in adoption order', () => {
    declare('eu-west-1');
    const a = new SensitiveString('a', 'sensitive', 'a', { restrictions: euOnly });
    const b = new SensitiveString('b', 'sensitive', 'b', {
      restrictions: { allowedEnvironments: ['production'] },
    });

    expect(a.concat(b).serialize().restrictions).toEqual([
      { allowedRegions: ['eu-west-1'] },
      { allowedEnvironments: ['production'] },
    ]);
  });

  it('validates the restrictions when the spec is made', () => {
    expect(() => environmentGuard([])).toThrow(RangeError);
    expect(() => environmentGuard({})).toThrow();
    expect(() => environmentGuard(undefined as never)).toThrow(TypeError);
  });

  describe('a custom restriction', () => {
    const custom = { custom: () => true };

    it('refuses serialize() with its own error, before reading the value', () => {
      const log: string[] = [];
      const value = new SensitiveString(CANARY, 'sensitive', 'e', {
        restrictions: [euOnly, custom],
        maxReveals: 1,
      });
      declare('eu-west-1');

      const error = caught(() =>
        value.serialize({ name: 'test', auditReveal: () => void log.push('audit') })
      );

      expect(error).toMatchObject({ constructor: UnserializableRestrictionError, label: 'e' });
      expect(log).toEqual([]);
      expect(value.revealCount).toBe(0);
    });

    it('refuses the handoff by the option name, beside a guard with no kind', () => {
      const value = new SensitiveString(CANARY, 'sensitive', 'e', {
        restrictions: custom,
        guards: [refusing('custom', 'mine')],
      });

      expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
        constructor: UnshareableConstraintError,
        constraints: ['restrictions', 'guards'],
      });
    });

    it('refuses the handoff by the option name alone when that is all', () => {
      const value = new SensitiveString(CANARY, 'sensitive', 'e', { restrictions: custom });

      expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
        constraints: ['restrictions'],
      });
    });
  });

  it('refuses a kind of its own that claims the restrictions field', () => {
    const mine: GuardKind = {
      kind: 'my-regions',
      fields: ['restrictions'],
      policyFields: [],
      shape: (specs) => specs,
      encode: () => 'drop',
      decode: () => [],
    };

    expect(() => createSensitive({ kinds: [mine] })).toThrow(
      "belongs to the package's 'environment' kind"
    );
  });

  it('refuses the wire in a class not given the environment kind, naming the kind', () => {
    declare('eu-west-1');
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 'e', { restrictions: euOnly });

    expect(caught(() => value.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['environment'],
    });

    const wire = new SensitiveString(CANARY, 'sensitive', 'e', {
      restrictions: euOnly,
    }).serialize();

    expect(caught(() => Bound.deserialize(wire))).toMatchObject({
      constructor: UnknownWireFieldError,
      packageKinds: ['environment'],
    });
  });

  it('carries the restrictions across the wire in a class given the environment kind', () => {
    declare('eu-west-1');
    const Bound = createSensitive({ kinds: [environmentKind] });
    const value = new Bound(CANARY, 'sensitive', 'e', { guards: [environmentGuard(euOnly)] });

    const wire = value.serialize(undefined);
    const received = Bound.deserialize(wire);

    expect(wire.restrictions).toEqual([{ allowedRegions: ['eu-west-1'] }]);
    expect(received.reveal(undefined)).toBe(CANARY);

    declare('us-east-1');
    expect(() => received.reveal(undefined)).toThrow(EnvironmentRestrictedError);
  });
});

describe('budget', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('lists the guard the limits build, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', {
      maxReveals: 1,
      revealWindow: 1_000,
      maxRevealsPerWindow: 5,
    });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['budget', 'budget', true],
    ]);
  });

  it('builds no guard for options that set no limit', () => {
    expect(guardsOf(new SensitiveString(CANARY, 'sensitive', 'b', {}))).toEqual([]);
  });

  it('runs ahead of a caller guard in its slot across the states of a derivative', () => {
    const first = new SensitiveString('a', 'sensitive', 'a', {
      guards: [refusing('budget', 'mine')],
    });
    const second = new SensitiveString('b', 'sensitive', 'b', { maxReveals: 1 });
    second.reveal();

    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [first, second]);

    expect(caught(() => derived.reveal(undefined))).toBeInstanceOf(RevealLimitExceededError);
  });

  it('reports a spent lifetime limit ahead of a rate limit, whichever state holds it', () => {
    vi.useFakeTimers({ now: 0 });
    const rated = new SensitiveString('a', 'sensitive', 'a', {
      revealWindow: 1_000,
      maxRevealsPerWindow: 1,
    });
    const limited = new SensitiveString('b', 'sensitive', 'b', { maxReveals: 1 });
    rated.reveal();
    limited.reveal();

    const derived = deriveSensitiveString('ab', 'sensitive', 'ab', [rated, limited]);

    expect(caught(() => derived.reveal(undefined))).toMatchObject({
      constructor: RevealLimitExceededError,
      limit: 1,
      attempts: 2,
      label: 'ab',
    });
  });

  it('reports the longest wait among the windows of a derivative', () => {
    vi.useFakeTimers({ now: 0 });
    const short = new SensitiveString('a', 'sensitive', 'a', {
      revealWindow: 1_000,
      maxRevealsPerWindow: 1,
    });
    const long = new SensitiveString('b', 'sensitive', 'b', {
      revealWindow: 5_000,
      maxRevealsPerWindow: 2,
    });
    short.reveal();
    long.reveal();
    long.reveal();

    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [short, long]);

    expect(caught(() => derived.reveal(undefined))).toMatchObject({
      constructor: RevealRateLimitError,
      retryAfter: 5_000,
      windowLimit: 2,
    });
  });

  it('charges every state of a derivative once per exposing read', () => {
    const first = new SensitiveString('a', 'sensitive', 'a', { maxReveals: 3 });
    const second = new SensitiveString('b', 'sensitive', 'b', { maxReveals: 5 });

    const derived = deriveSensitiveString('ab', 'sensitive', undefined, [first, second]);
    derived.reveal(undefined);

    expect([first.revealsRemaining, second.revealsRemaining]).toEqual([2, 4]);
    expect(revealsRemaining(derived)).toBe(2);
  });

  it('charges an exposing read and neither a comparison nor a refused read', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', {
      maxReveals: 2,
      guards: [
        defineGuard('custom', 'sometimes', () => ({
          check(access, ctx) {
            if (ctx?.name === 'refuse') {
              throw new TestRefusal('custom');
            }
            void access;
          },
        })),
      ],
    });

    expect(value.equals(CANARY)).toBe(true);
    expect(caught(() => value.reveal({ name: 'refuse' }))).toBeInstanceOf(TestRefusal);
    expect(value.revealsRemaining).toBe(2);

    value.reveal();

    expect(value.revealsRemaining).toBe(1);
    expect(value.revealCount).toBe(1);
  });

  it('passes a comparison and a renewal once exhausted', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', { maxReveals: 1, ttl: 60_000 });
    value.reveal();

    expect(value.isExhausted()).toBe(true);
    expect(value.equals(CANARY)).toBe(true);
    expect(() => value.renew(120_000)).not.toThrow();
    expect(caught(() => value.reveal())).toBeInstanceOf(RevealLimitExceededError);
  });

  it('validates the limits when the spec is made, and refuses a spec that sets none', () => {
    expect(() => budgetGuard({ maxReveals: -1 })).toThrow(RangeError);
    expect(() => budgetGuard({ revealWindow: 1_000 })).toThrow(/maxRevealsPerWindow/);
    expect(() => budgetGuard({})).toThrow(
      'budgetGuard: expected maxReveals, or revealWindow with maxRevealsPerWindow'
    );
  });

  it('gives each value built from one spec its own count', () => {
    const spec = budgetGuard({ maxReveals: 1 });
    const Bound = createSensitive({ kinds: [budgetKind] });
    const one = new Bound('one', 'sensitive', 'one', { guards: [spec] });
    const two = new Bound('two', 'sensitive', 'two', { guards: [spec] });

    expect(one.reveal(undefined)).toBe('one');
    expect(two.reveal(undefined)).toBe('two');
    expect([revealsRemaining(one), revealsRemaining(two)]).toEqual([0, 0]);
    expect([isExhausted(one), isExhausted(two)]).toEqual([true, true]);
  });

  it('gives each value built from one spec its own window', () => {
    vi.useFakeTimers({ now: 0 });
    const spec = budgetGuard({ revealWindow: 1_000, maxRevealsPerWindow: 1 });
    const Bound = createSensitive({ kinds: [budgetKind] });
    const one = new Bound('one', 'sensitive', 'one', { guards: [spec] });
    const two = new Bound('two', 'sensitive', 'two', { guards: [spec] });

    expect(one.reveal(undefined)).toBe('one');
    expect(two.reveal(undefined)).toBe('two');
    expect(caught(() => one.reveal(undefined))).toBeInstanceOf(RevealRateLimitError);
  });

  it('answers revealsRemaining() and isExhausted() for a value with no limit', () => {
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 'b');

    expect(revealsRemaining(value)).toBeUndefined();
    expect(isExhausted(value)).toBe(false);
  });

  it('keeps the members on the facade only', () => {
    const Bound = createSensitive({ kinds: [budgetKind] });
    const value = new Bound(CANARY, 'sensitive', 'b', { maxReveals: 1 });

    expect('revealsRemaining' in value).toBe(false);
    expect('isExhausted' in value).toBe(false);
    expect(revealsRemaining(value)).toBe(1);
  });

  it('drops the budget from the wire, through the facade and a class given the kind', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', { maxReveals: 1 });
    const Bound = createSensitive({ kinds: [budgetKind] });
    const bound = new Bound(CANARY, 'sensitive', 'b', { maxReveals: 1 });

    const expected = { __sensitive: true, klass: 'sensitive', value: CANARY, label: 'b' };
    expect(value.serialize()).toEqual(expected);
    expect(bound.serialize(undefined)).toEqual(expected);
    // serialize() exposes the value, so it spends the budget.
    expect(value.isExhausted()).toBe(true);
  });

  it('refuses the wire in a class not given the budget kind, before reading', () => {
    const log: string[] = [];
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 'b', { maxReveals: 1 });

    const error = caught(() =>
      value.serialize({ name: 'test', auditReveal: () => void log.push('audit') })
    );

    expect(error).toMatchObject({ constructor: UnserializableGuardError, kinds: ['budget'] });
    expect((error as Error).message).not.toContain(CANARY);
    expect(log).toEqual([]);
    expect(revealsRemaining(value)).toBe(1);
  });

  it.each([
    [{ maxReveals: 1 }, ['maxReveals']],
    [{ revealWindow: 1_000, maxRevealsPerWindow: 1 }, ['revealWindow', 'maxRevealsPerWindow']],
    [
      { maxReveals: 1, revealWindow: 1_000, maxRevealsPerWindow: 1 },
      ['maxReveals', 'revealWindow', 'maxRevealsPerWindow'],
    ],
  ])('refuses the handoff by the option names: %o', (limits, constraints) => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', limits);

    expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
      constructor: UnshareableConstraintError,
      constraints,
    });
  });

  it('refuses the handoff by the option names beside a guard with no kind', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', {
      maxReveals: 1,
      guards: [refusing('custom', 'mine')],
    });

    expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
      constraints: ['maxReveals', 'guards'],
    });
  });

  it('refuses the handoff by the option names in a class given the kind', () => {
    const Bound = createSensitive({ kinds: [budgetKind] });
    const value = new Bound(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 2 })] });

    expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
      constructor: UnshareableConstraintError,
      constraints: ['maxReveals'],
    });
  });
});
