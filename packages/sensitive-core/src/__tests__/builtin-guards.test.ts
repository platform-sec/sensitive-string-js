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
  ExpiredSensitiveValueError,
  RenewalNotAllowedError,
  RevealLimitExceededError,
  RevealRateLimitError,
  DestinationRestrictedError,
  EnvironmentRestrictedError,
  setEnvironmentInfo,
  UnserializableRestrictionError,
  UnknownWireFieldError,
  GuardRefusal,
  SensitiveString,
  UnreleasedSensitiveValueError,
  UnserializableGuardError,
  getPolicy,
  pruneRevocations,
  RevocationList,
  registerPolicy,
  revokeByLabel,
  RevokedSensitiveValueError,
  type SensitivityClass,
  type SensitivityPolicy,
  type RevealContext,
} from '../index.js';
import { UnshareableConstraintError, toWorkerPayload } from '../entry/worker.js';
import {
  renewGuard,
  createSensitive,
  defineGuard,
  guardsOf,
  type GuardEntry,
  type GuardKind,
  type GuardSlot,
} from '@platform-sec/sensitive-string-lite';
import { ttlGuard, ttlGuardKind } from '@platform-sec/sensitive-string-lite/ttl';
import {
  budgetGuard,
  budgetGuardKind,
  isExhausted,
  revealsRemaining,
} from '@platform-sec/sensitive-string-lite/budget';
import {
  environmentGuard,
  environmentGuardKind,
} from '@platform-sec/sensitive-string-lite/environment';
import {
  destinationGuard,
  destinationGuardKind,
} from '@platform-sec/sensitive-string-lite/destination';
import { workerFor } from '@platform-sec/sensitive-string-lite/worker';
import { releaseGuard, releaseGuardKind } from '@platform-sec/sensitive-string-lite/release';
import {
  processRevocations,
  revocationGuard,
  revocationGuardKind,
} from '@platform-sec/sensitive-string-lite/revocation';
// Internal: the construction point every derivation routes through.
import { deriveSensitiveString } from '../../../sensitive-lite/src/sensitive-string.js';
// Internal: what the facade's expiry members read, for a class without them.
import { expiresAt, isExpired, renew } from '../../../sensitive-lite/src/ttl.js';
// Internal: what the facade's revocation members read, likewise.
import { isRevoked, revoke } from '../../../sensitive-lite/src/revocation.js';
import { concat } from '../../../sensitive-lite/src/strings.js';
import { resetEnvironmentInfo, resetPolicies } from '../testing.js';

const CANARY = 'LEAKED_SECRET_builtin_guards_5e02aa';

/** A value's guards but the revocation guard every `SensitiveString` has. */
function added(value: SensitiveString<SensitivityClass>): readonly GuardEntry[] {
  return guardsOf(value).filter(({ guard }) => guard.kind !== 'revocation');
}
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
    const forged: GuardKind = { ...releaseGuardKind };

    expect(() => createSensitive({ kinds: [forged] })).toThrow(
      "'release' is the kind of one of the package's own guards"
    );
    expect(() => createSensitive({ kinds: [releaseGuardKind] })).not.toThrow();
  });
});

describe('release', () => {
  it('lists the guard releasedBy builds, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r', { releasedBy: NEVER });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['revoked', 'revocation', true],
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
    const Bound = createSensitive({ kinds: [releaseGuardKind] });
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
    const value = new Bound(CANARY, 'sensitive', 'r', {
      guards: [releaseGuard(Promise.resolve(true))],
    });
    await Promise.resolve();
    await Promise.resolve();

    expect(value.reveal(undefined)).toBe(CANARY);
    expect(caught(() => value.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['release'],
    });
  });

  it('drops it from the wire in a class given the release kind', async () => {
    const Bound = createSensitive({ kinds: [releaseGuardKind] });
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
      ['revoked', 'revocation', true],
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
    const value = new Bound(CANARY, 'credential', 'd', { guards: [destinationGuard(binding)] });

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
      /destinationGuardKind from '@platform-sec\/sensitive-string-lite\/destination'/
    );
    expect((error as Error).message).not.toContain(CANARY);
  });

  it('carries the binding across the wire in a class given the destination kind', () => {
    const Bound = createSensitive({ kinds: [destinationGuardKind] });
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
    const Bound = createSensitive({ kinds: [destinationGuardKind] });
    const value = new Bound(CANARY, 'credential', 'd', { guards: [destinationGuard(binding)] });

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
      ['revoked', 'revocation', true],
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
    const value = new Bound(CANARY, 'sensitive', 'e', { guards: [environmentGuard(euOnly)] });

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
    const Bound = createSensitive({ kinds: [environmentGuardKind] });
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
      ['revoked', 'revocation', true],
      ['budget', 'budget', true],
    ]);
  });

  it('builds no guard for options that set no limit', () => {
    expect(added(new SensitiveString(CANARY, 'sensitive', 'b', {}))).toEqual([]);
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
    const Bound = createSensitive({ kinds: [budgetGuardKind] });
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
    const Bound = createSensitive({ kinds: [budgetGuardKind] });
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
    const Bound = createSensitive({ kinds: [budgetGuardKind] });
    const value = new Bound(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 1 })] });

    expect('revealsRemaining' in value).toBe(false);
    expect('isExhausted' in value).toBe(false);
    expect(revealsRemaining(value)).toBe(1);
  });

  it('drops the budget from the wire, through the facade and a class given the kind', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'b', { maxReveals: 1 });
    const Bound = createSensitive({ kinds: [budgetGuardKind] });
    const bound = new Bound(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 1 })] });

    const expected = { __sensitive: true, klass: 'sensitive', value: CANARY, label: 'b' };
    expect(value.serialize()).toEqual(expected);
    expect(bound.serialize(undefined)).toEqual(expected);
    // serialize() exposes the value, so it spends the budget.
    expect(value.isExhausted()).toBe(true);
  });

  it('refuses the wire in a class not given the budget kind, before reading', () => {
    const log: string[] = [];
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 1 })] });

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
    const Bound = createSensitive({ kinds: [budgetGuardKind] });
    const value = new Bound(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 2 })] });

    expect(caught(() => toWorkerPayload({ token: value }))).toMatchObject({
      constructor: UnshareableConstraintError,
      constraints: ['maxReveals'],
    });
  });
});

describe('ttl', () => {
  const policy = (klass: 'sensitive' | 'credential', extra: Partial<SensitivityPolicy>) => ({
    ...getPolicy(klass),
    ...extra,
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const ownTtl = (value: object) =>
    guardsOf(value as SensitiveString).find(({ guard }) => guard.kind === 'ttl')?.guard;

  it('lists the guard the expiry options build, owned by the value', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 't', { ttl: 60_000 });

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['revoked', 'revocation', true],
      ['expired', 'ttl', true],
    ]);
  });

  it('builds no guard for a value with no expiry option under a policy that sets none', () => {
    expect(added(new SensitiveString(CANARY, 'credential', 't'))).toEqual([]);
  });

  it("builds the policy's deadline for a value whose caller set none", () => {
    vi.useFakeTimers({ now: 0 });
    const Bound = createSensitive({
      policies: { sensitive: policy('sensitive', { defaultTtl: 1_000 }) },
      kinds: [ttlGuardKind],
    });
    const value = new Bound(CANARY, 'sensitive', 't');

    expect(expiresAt(value)?.getTime()).toBe(1_000);
  });

  // The facade's: `ttlGuard()` takes a deadline, so only the option can ask
  // for a callback on the policy's.
  it("keeps an onExpire given alone for the policy's deadline", () => {
    vi.useFakeTimers({ now: 0 });
    const fired: string[] = [];
    registerPolicy(policy('sensitive', { defaultTtl: 1_000 }), { overwrite: true });

    try {
      const value = new SensitiveString(CANARY, 'sensitive', 't', {
        onExpire: () => void fired.push('t'),
      });
      vi.setSystemTime(1_000);

      expect(isExpired(value)).toBe(true);
      expect(fired).toEqual(['t']);
    } finally {
      resetPolicies();
    }
  });

  it("reports a derivative's renewals as none, however often its source renewed", () => {
    const owner = new SensitiveString(CANARY, 'sensitive', 'o', { ttl: 60_000 });
    owner.renew(1_000);
    const derived = owner.substring(1);

    expect(owner.renewalCount).toBe(1);
    expect(derived.renewalCount).toBe(0);
    expect(derived.isRenewable()).toBe(false);
  });

  it('runs ahead of a caller guard in its slot across the states of a derivative', () => {
    vi.useFakeTimers({ now: 0 });
    const first = new SensitiveString('a', 'sensitive', 'a', {
      guards: [refusing('expired', 'mine')],
    });
    const second = new SensitiveString('b', 'sensitive', 'b', { ttl: 0 });

    const derived = deriveSensitiveString('ab', 'sensitive', 'ab', [first, second]);

    expect(caught(() => derived.reveal(undefined))).toMatchObject({
      constructor: ExpiredSensitiveValueError,
      label: 'ab',
    });
  });

  it('reports the earliest passed deadline and notifies every expired source once', () => {
    vi.useFakeTimers({ now: 10_000 });
    const fired: string[] = [];
    const early = new SensitiveString('a', 'sensitive', 'a', {
      expiresAt: new Date(1_000),
      onExpire: () => void fired.push('early'),
    });
    const late = new SensitiveString('b', 'sensitive', 'b', {
      expiresAt: new Date(5_000),
      onExpire: () => void fired.push('late'),
    });
    const live = new SensitiveString('c', 'sensitive', 'c', {
      ttl: 60_000,
      onExpire: () => void fired.push('live'),
    });

    const derived = deriveSensitiveString('abc', 'sensitive', undefined, [late, early, live]);

    expect(caught(() => derived.reveal(undefined))).toMatchObject({
      expiredAt: new Date(1_000),
    });
    expect(caught(() => derived.equals('abc', undefined))).toBeInstanceOf(
      ExpiredSensitiveValueError
    );
    expect(fired.sort()).toEqual(['early', 'late']);
  });

  it('refuses a read and a comparison once expired, and passes a renewal', () => {
    vi.useFakeTimers({ now: 0 });
    const value = new SensitiveString(CANARY, 'sensitive', 't', { ttl: 1_000 });
    vi.setSystemTime(1_000);

    const error = caught(() => value.reveal());

    expect(error).toMatchObject({ constructor: ExpiredSensitiveValueError, slot: 'expired' });
    expect((error as Error).message).not.toContain(CANARY);
    expect(caught(() => value.equals(CANARY))).toBeInstanceOf(ExpiredSensitiveValueError);

    value.renew(5_000);

    expect(value.expiresAt?.getTime()).toBe(6_000);
    expect(value.reveal()).toBe(CANARY);
  });

  it('validates the options when the spec is made', () => {
    expect(() => ttlGuard({})).toThrow('ttlGuard: expected ttl or expiresAt');
    expect(() => ttlGuard({ ttl: -1 })).toThrow(RangeError);
    expect(() => ttlGuard({ ttl: 1, expiresAt: new Date() })).toThrow(/mutually exclusive/);
    expect(() => ttlGuard(null as never)).toThrow(/options object/);
  });

  it('decides the deadline under the policy of the class, for a spec passed as a guard too', () => {
    vi.useFakeTimers({ now: 0 });
    const Bound = createSensitive({
      policies: { sensitive: policy('sensitive', { maxTtl: 1_000, allowRenewal: false }) },
      kinds: [ttlGuardKind],
    });
    const value = new Bound(CANARY, 'sensitive', 't', { guards: [ttlGuard({ ttl: 60_000 })] });

    expect(expiresAt(value)?.getTime()).toBe(1_000);
    expect(caught(() => renew(value, 1_000, {}, undefined))).toMatchObject({
      constructor: RenewalNotAllowedError,
      reason: 'policy',
    });
  });

  it('refuses a value without a deadline when the policy requires one, and two deadlines', () => {
    const Bound = createSensitive({
      policies: { credential: policy('credential', { requireExpiration: true }) },
      kinds: [ttlGuardKind],
    });

    expect(() => new Bound(CANARY, 'credential', 't')).toThrow(/requires an expiration/);
    expect(
      () =>
        new Bound(CANARY, 'credential', 't', {
          guards: [ttlGuard({ ttl: 1_000 }), ttlGuard({ ttl: 2_000 })],
        })
    ).toThrow('a value has one deadline');
  });

  it('refuses a policy field of the ttl kind in a class not given it, naming the kind', () => {
    expect(() =>
      createSensitive({ policies: { sensitive: policy('sensitive', { defaultTtl: 1_000 }) } })
    ).toThrow(
      "sets 'defaultTtl', which no kind reads; pass the guard kind that reads it in kinds, " +
        "which is ttlGuardKind from '@platform-sec/sensitive-string-lite/ttl'"
    );
  });

  it('applies the class default for renewal in a class not given the kind', () => {
    const Bound = createSensitive();
    const credential = new Bound(CANARY, 'credential', 'c', {
      guards: [ttlGuard({ ttl: 60_000 })],
    });
    const sensitive = new Bound(CANARY, 'sensitive', 's', { guards: [ttlGuard({ ttl: 60_000 })] });

    expect(caught(() => renew(credential, 1_000, {}, undefined))).toMatchObject({
      reason: 'policy',
    });
    expect(() => renew(sensitive, 1_000, {}, undefined)).not.toThrow();
  });

  it('renews through renewGuard(), and refuses a request that is not a renewal', () => {
    vi.useFakeTimers({ now: 0 });
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 't', { guards: [ttlGuard({ ttl: 1_000 })] });
    const guard = ownTtl(value)!;

    renewGuard(value, guard, { additionalTtl: 2_000 }, undefined);

    expect(expiresAt(value)?.getTime()).toBe(3_000);
    expect(() => renewGuard(value, guard, 2_000, undefined)).toThrow(
      "a 'ttl' guard renews with { additionalTtl, options }"
    );
  });

  it('refuses a renewal of a derivative and of a value with no deadline, in that order', () => {
    const owner = new SensitiveString(CANARY, 'sensitive', 'o');
    const derived = owner.substring(1);

    expect(caught(() => derived.renew(1_000))).toMatchObject({ reason: 'derived' });
    expect(caught(() => owner.renew(1_000))).toMatchObject({ reason: 'no-expiration' });
  });

  it('gives each value built from one spec its own deadline', () => {
    vi.useFakeTimers({ now: 0 });
    const spec = ttlGuard({ ttl: 1_000 });
    const Bound = createSensitive({ kinds: [ttlGuardKind] });
    const one = new Bound('one', 'sensitive', 'one', { guards: [spec] });
    const two = new Bound('two', 'sensitive', 'two', { guards: [spec] });

    renew(one, 5_000, {}, undefined);
    vi.setSystemTime(1_000);

    expect(isExpired(one)).toBe(false);
    expect(isExpired(two)).toBe(true);
  });

  it('keeps the members on the facade only', () => {
    const Bound = createSensitive({ kinds: [ttlGuardKind] });
    const value = new Bound(CANARY, 'sensitive', 't', { guards: [ttlGuard({ ttl: 1_000 })] });

    for (const member of ['expiresAt', 'isExpired', 'ttlRemaining', 'isRenewable', 'renew']) {
      expect(member in value).toBe(false);
    }
  });

  it('refuses the wire in a class not given the ttl kind, both ways', () => {
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'sensitive', 't', { guards: [ttlGuard({ ttl: 60_000 })] });

    expect(caught(() => value.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['ttl'],
    });

    const wire = new SensitiveString(CANARY, 'sensitive', 't', { ttl: 60_000 }).serialize();
    const error = caught(() => Bound.deserialize(wire));

    expect(error).toMatchObject({ constructor: UnknownWireFieldError, fields: ['expiresAt'] });
    expect((error as Error).message).toContain('ttlGuardKind');
    expect((error as Error).message).not.toContain(CANARY);
  });

  it('carries the earliest deadline across the wire in a class given the kind', () => {
    vi.useFakeTimers({ now: 0 });
    const Bound = createSensitive({ kinds: [ttlGuardKind] });
    const first = new Bound('a', 'sensitive', 'a', { guards: [ttlGuard({ ttl: 5_000 })] });
    const second = new Bound('b', 'sensitive', 'b', { guards: [ttlGuard({ ttl: 2_000 })] });
    const joined = concat(first, second, undefined);

    const wire = joined.serialize(undefined);

    expect(wire.expiresAt).toBe(new Date(2_000).toISOString());
    expect(expiresAt(Bound.deserialize(wire))?.getTime()).toBe(2_000);
  });

  it("caps a deadline from the wire by the receiver's policy", () => {
    vi.useFakeTimers({ now: 0 });
    const Bound = createSensitive({
      policies: { sensitive: policy('sensitive', { maxTtl: 1_000 }) },
      kinds: [ttlGuardKind],
    });

    const value = Bound.deserialize({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      expiresAt: new Date(60_000).toISOString(),
    });

    expect(expiresAt(value)?.getTime()).toBe(1_000);
  });

  it('drops a guard with no deadline from the wire', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 't', { allowRenewal: true });

    expect(added(value)).toHaveLength(1);
    expect(value.serialize()).not.toHaveProperty('expiresAt');
  });
});

describe('revocation', () => {
  afterEach(() => {
    pruneRevocations(Date.now() + 1);
  });

  it('gives every value a revocation guard, which a derivative shares', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r');
    const derived = value.substring(0, 4);

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['revoked', 'revocation', true],
    ]);
    expect(guardsOf(derived)).toEqual([{ guard: guardsOf(value)[0]!.guard, owned: false }]);

    derived.revoke('leaked through the substring');

    expect(caught(() => value.reveal())).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'instance',
      reason: 'leaked through the substring',
    });
  });

  it('names the value being read, while matching the label each source was built with', () => {
    const first = new SensitiveString('a', 'sensitive', 'source-a');
    const second = new SensitiveString('b', 'sensitive', 'source-b');
    const derived = deriveSensitiveString('ab', 'sensitive', 'joined', [first, second]);

    revokeByLabel('source-b', 'compromised');

    expect(caught(() => derived.reveal(undefined))).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'label',
      label: 'joined',
    });
    expect(first.reveal()).toBe('a');
  });

  it('runs ahead of a caller guard in its slot, which a revoked read never reaches', () => {
    const log: string[] = [];
    const mine = defineGuard('revoked', 'mine', () => ({
      check: (access) => void log.push(access),
    }));
    const value = new SensitiveString(CANARY, 'sensitive', 'r', { guards: [mine] });

    expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['revocation', 'mine']);

    revokeByLabel('r', 'compromised');

    expect(caught(() => value.reveal())).toBeInstanceOf(RevokedSensitiveValueError);
    expect(log).toEqual([]);
  });

  it('revokes a value of a class with the kind, and not one of a class without it', () => {
    const With = createSensitive({ kinds: [revocationGuardKind], revocations: processRevocations });
    const Without = createSensitive({});
    const kept = new With(CANARY, 'sensitive', 'listed');
    const bare = new Without(CANARY, 'sensitive', 'listed');

    revokeByLabel('listed', 'compromised');

    expect(caught(() => kept.reveal(undefined))).toBeInstanceOf(RevokedSensitiveValueError);
    expect(isRevoked(kept)).toBe(true);
    expect(guardsOf(bare)).toEqual([]);
    expect(isRevoked(bare)).toBe(false);
    expect(bare.reveal(undefined)).toBe(CANARY);

    revoke(bare, 'nothing to revoke', undefined);
    expect(bare.reveal(undefined)).toBe(CANARY);
  });

  it('checks a registry given to a value of a class without the kind, which cannot send it', () => {
    const Without = createSensitive({});
    const registry = new RevocationList();
    const value = new Without(CANARY, 'sensitive', 'registered', {
      guards: [revocationGuard(registry)],
    });

    registry.revoke('registered', 'rotated');

    expect(caught(() => value.reveal(undefined))).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'registry',
    });

    const other = new Without(CANARY, 'sensitive', 'other', {
      guards: [revocationGuard(registry)],
    });

    expect(caught(() => other.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['revocation'],
    });
  });

  // Before 2a the constructor checked the expiry options, the budget, the
  // registry, the restrictions, the destinations, the release and the guards,
  // in that order, and a value with two bad options reports the first.
  it('checks a registry where it always did: after the expiry and budget, before the rest', () => {
    const bad = { revocationRegistry: 'redis' as never };
    const build = (options: object) => () =>
      new SensitiveString(CANARY, 'sensitive', 'r', { ...bad, ...options });

    expect(build({ ttl: -1 })).toThrow(RangeError);
    expect(build({ maxReveals: -1 })).toThrow(RangeError);
    expect(build({ restrictions: [] })).toThrow('revocationRegistry must be an object');
    expect(build({ destinations: [] })).toThrow('revocationRegistry must be an object');
    expect(build({ releasedBy: 'soon' })).toThrow('revocationRegistry must be an object');
    expect(build({ guards: 'not a list' })).toThrow('revocationRegistry must be an object');
    expect(build({})).toThrow('revocationRegistry must be an object');
  });

  // Not as before 2a, where a policy's expiry was decided with the expiry
  // options, first: it is decided when the value's ttl guard is created, after
  // every option has been checked. Only a value with two faults can tell.
  it("decides the policy's expiry after every option", () => {
    registerPolicy({ ...getPolicy('sensitive'), requireExpiration: true }, { overwrite: true });

    try {
      const build = (options: object) => () =>
        new SensitiveString(CANARY, 'sensitive', 'r', options);

      expect(build({})).toThrow('requires an expiration');
      expect(build({ restrictions: [] })).toThrow(RangeError);
      expect(build({ revocationRegistry: 'redis' })).toThrow(
        'revocationRegistry must be an object'
      );
    } finally {
      resetPolicies();
    }
  });

  // Not as before 2a either, where the revocation fields were read after the
  // value was built: they are the revocation kind's, decoded with the rest.
  it('refuses a malformed revoked field before the policy decides the expiry', () => {
    const Bound = createSensitive({
      policies: { sensitive: { ...getPolicy('sensitive'), requireExpiration: true } },
      kinds: [ttlGuardKind, revocationGuardKind],
    });

    expect(() =>
      Bound.deserialize({ __sensitive: true, klass: 'sensitive', value: CANARY, revoked: false })
    ).toThrow('revoked must be true or absent');
    expect(() =>
      Bound.deserialize({ __sensitive: true, klass: 'sensitive', value: CANARY })
    ).toThrow('requires an expiration');
  });

  it("rebuilds a payload marked revoked with one guard, latched as the wire's", () => {
    revokeByLabel('carried', 'listed here too');

    const value = SensitiveString.deserialize({
      __sensitive: true,
      klass: 'sensitive',
      label: 'carried',
      value: CANARY,
      revoked: true,
      revocationReason: 'sender rotated it',
    });

    expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['revocation']);
    expect(caught(() => value.reveal())).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'wire',
      reason: 'sender rotated it',
    });
  });

  it('never writes the revocation fields, and drops the guard from both sends', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r');

    expect(Object.keys(value.serialize()).sort()).toEqual([
      '__sensitive',
      'klass',
      'label',
      'value',
    ]);
    expect(() => toWorkerPayload({ value }, { context: { name: 'handoff' } })).not.toThrow();
  });

  it('names the kind to import when a class without it receives a revoked payload', () => {
    const Without = createSensitive({});
    const error = caught(() =>
      Without.deserialize({ __sensitive: true, klass: 'sensitive', value: CANARY, revoked: true })
    );

    expect(error).toMatchObject({
      constructor: UnknownWireFieldError,
      fields: ['revoked'],
      packageKinds: ['revocation'],
    });
    expect((error as Error).message).toMatch(
      /revocationGuardKind from '@platform-sec\/sensitive-string-lite\/revocation'/
    );
    expect((error as Error).message).not.toContain(CANARY);
  });
});
