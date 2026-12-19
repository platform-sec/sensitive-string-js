/**
 * Guards from outside the class, run by the gate in slots it owns.
 *
 * What these pin is the set of rules the gate keeps for a constraint it does
 * not know: the order is the slots' and never the caller's; a refused access
 * reaches neither the policy nor the audit hook and commits nothing; each value
 * gets its own guard from a shared spec while a derivative shares its sources';
 * holding a handle grants nothing; a guard's renewal is held to every check
 * `renew()` is; and a guard with no wire form refuses the wire rather than
 * vanishing on it.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ClearedSensitiveValueError,
  EnvironmentRestrictedError,
  ExpiredSensitiveValueError,
  GuardRefusal,
  RenewalNotAllowedError,
  RevealLimitExceededError,
  RevokedSensitiveValueError,
  SensitiveString,
  UnreleasedSensitiveValueError,
  UnserializableGuardError,
  getPolicy,
  pruneRevocations,
  registerPolicy,
  revokeByLabel,
  setEnvironmentInfo,
} from '../index.js';
import { UnshareableConstraintError, toWorkerPayload } from '../entry/worker.js';
import {
  GUARD_SLOTS,
  defineGuard,
  guardsOf,
  policyOf,
  renewGuard,
} from '@platform-sec/sensitive-string-lite';
import { revocationGuardKind } from '@platform-sec/sensitive-string-lite/revocation';
import type { RevealAccess, RevealContext } from '../index.js';
import {
  type GuardAccess,
  type GuardEntry,
  type GuardSlot,
  type GuardSpec,
  type RenewalPlan,
} from '@platform-sec/sensitive-string-lite';
import { resetEnvironmentInfo, resetPolicies } from '../testing.js';

const CANARY = 'GUARD_PIPELINE_CANARY_71b3';

/** A value's guards but the revocation guard every `SensitiveString` has, first in the list. */
function added(value: SensitiveString): readonly GuardEntry[] {
  return guardsOf(value).filter(({ guard }) => guard.kind !== 'revocation');
}
const START = new Date('2026-12-10T12:00:00.000Z');

class TestRefusal extends GuardRefusal {
  override readonly name = 'TestRefusal';
  override readonly code = 'test-refusal';

  constructor(
    override readonly slot: GuardSlot,
    readonly kind: string
  ) {
    super(`refused by the ${kind} guard`);
  }
}

/** A guard that records its calls and refuses the accesses `refuse` names. */
function recording(
  slot: GuardSlot,
  kind: string,
  log: string[],
  refuse: (access: GuardAccess) => boolean = () => false
): GuardSpec {
  return defineGuard(slot, kind, () => ({
    check(access) {
      log.push(`${kind}:check:${access}`);
      if (refuse(access)) {
        throw new TestRefusal(slot, kind);
      }
    },
    commit(access) {
      log.push(`${kind}:commit:${access}`);
    },
  }));
}

/** Refuses every access once `armed` is set, so a value can be spent first. */
function armable(slot: GuardSlot, kind: string): { spec: GuardSpec; arm: () => void } {
  let armed = false;
  return {
    spec: defineGuard(slot, kind, () => ({
      check() {
        if (armed) {
          throw new TestRefusal(slot, kind);
        }
      },
    })),
    arm: () => {
      armed = true;
    },
  };
}

/** One exposure per value, and the state lives per guard. */
const singleUse = defineGuard('budget', 'single-use', () => {
  let used = false;
  return {
    check(access) {
      if (access === 'expose' && used) {
        throw new TestRefusal('budget', 'single-use');
      }
    },
    commit(access) {
      if (access === 'expose') {
        used = true;
      }
    },
  };
});

/** A lease that lapses after a second and renews by a number of milliseconds. */
const lease = defineGuard('expired', 'lease', () => {
  let until = Date.now() + 1_000;
  return {
    check(access) {
      if (access !== 'renew' && Date.now() > until) {
        throw new TestRefusal('expired', 'lease');
      }
    },
    planRenewal(request) {
      if (typeof request !== 'number' || request <= 0) {
        throw new RangeError('lease: renew by a positive number of milliseconds');
      }
      const next = until + request;
      return {
        details: {
          operation: 'renew',
          previousExpiresAt: new Date(until).toISOString(),
          expiresAt: new Date(next).toISOString(),
          renewalCount: 1,
        },
        commit() {
          until = next;
        },
      };
    },
  };
});

function caught(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected a refusal');
}

function recordingPolicy(log: string[], refuse: (access: RevealAccess) => boolean = () => false) {
  registerPolicy(
    {
      ...getPolicy('sensitive'),
      checkRevealAllowed: (_ctx, _value, access) => {
        log.push(`policy:${access}`);
        if (refuse(access)) {
          throw new Error(`policy refused ${access}`);
        }
      },
    },
    { overwrite: true }
  );
}

function auditing(log: string[], fail = false): RevealContext {
  return {
    name: 'guard-pipeline',
    auditReveal: (_value, details) => {
      log.push(`audit:${details.operation}`);
      if (fail) {
        throw new Error('audit sink down');
      }
    },
  };
}

beforeEach(() => {
  resetPolicies();
  resetEnvironmentInfo();
  pruneRevocations(Date.now() + 1);
  vi.useFakeTimers();
  vi.setSystemTime(START);
});

afterEach(() => {
  vi.useRealTimers();
  resetPolicies();
  resetEnvironmentInfo();
  pruneRevocations(Date.now() + 1);
});

describe('defineGuard', () => {
  it('mints no spec or handle through the constructor an instance exposes', () => {
    const spec = defineGuard('custom', 'mintable', () => ({ check() {} }));
    const value = new SensitiveString(CANARY, 'sensitive', 'mint', { guards: [spec] });
    const handle = added(value)[0]!.guard;
    type Ctor = new (...args: unknown[]) => unknown;
    const SpecClass = (spec as object).constructor as Ctor;
    const HandleClass = (handle as object).constructor as Ctor;

    // The module's own token is a symbol nobody outside it holds; a lookalike
    // is refused.
    expect(() => new SpecClass(Symbol('guard'), 'budget', 'budget', {})).toThrow(TypeError);
    expect(() => new HandleClass(Symbol('guard'), 'budget', 'budget')).toThrow(TypeError);

    // An object on the spec's prototype is not a spec.
    const forged = Object.defineProperties(
      Object.create(Object.getPrototypeOf(spec) as object) as object,
      { slot: { value: 'custom' }, kind: { value: 'forged' } }
    );
    expect(
      () => new SensitiveString(CANARY, 'sensitive', 'mint', { guards: [forged as never] })
    ).toThrow('every entry in guards must be a spec from defineGuard()');
  });

  it("gives a handle's or a spec's holder no way to its hooks through the class", () => {
    const spec = defineGuard('custom', 'reachable', () => ({ check() {}, commit() {} }));
    const value = new SensitiveString(CANARY, 'sensitive', 'reach', { guards: [spec] });
    value.revoke('pinned');
    const handles = guardsOf(value).map(({ guard }) => guard as object);

    // The revocation guard and the caller's: a built-in handle and another.
    expect(handles).toHaveLength(2);

    for (const holder of [spec as object, ...handles]) {
      const prototype = Object.getPrototypeOf(holder) as object;
      const cls = prototype.constructor;

      // A static member of the class would be public, and the class is one
      // property read from the holder: nothing beyond what every class has.
      expect(Reflect.ownKeys(cls).sort()).toEqual(['length', 'name', 'prototype']);
      expect(Reflect.ownKeys(prototype).sort()).toEqual(['constructor', 'kind', 'slot']);
      expect(Reflect.ownKeys(holder)).toEqual([]);
    }

    expect(() => value.reveal(undefined)).toThrow(RevokedSensitiveValueError);
  });

  // The construction reads the list for the revocation lead, for each kind's
  // shape() and for the guards themselves. An element that answered each read
  // differently could show a revocation spec to the lead's check alone and
  // leave the value with no revocation guard at all.
  it('reads each entry of guards once, so no entry is one spec to a check and another to use', () => {
    const noop = defineGuard('custom', 'noop', () => ({ check() {} }));
    const [revoked] = revocationGuardKind.decode({ revoked: true });
    let reads = 0;
    const guards: GuardSpec[] = [];
    Object.defineProperty(guards, 0, {
      enumerable: true,
      get: () => (++reads === 2 ? revoked! : noop),
    });

    const value = new SensitiveString(CANARY, 'sensitive', 'shifting', { guards });

    expect(reads).toBe(1);
    revokeByLabel('shifting', 'operator');
    expect(() => value.reveal(undefined)).toThrow(RevokedSensitiveValueError);
  });

  it('names the slots in gate order', () => {
    expect(GUARD_SLOTS).toEqual([
      'revoked',
      'expired',
      'environment',
      'destination',
      'release',
      'custom',
      'budget',
    ]);
    expect(Object.isFrozen(GUARD_SLOTS)).toBe(true);
  });

  it('refuses a slot it does not own, a kind that is not a slug, and a missing create', () => {
    const create = () => ({ check: () => undefined });

    expect(() => defineGuard('first' as GuardSlot, 'k', create)).toThrow(/slot must be one of/);
    expect(() => defineGuard('custom', 'Geo Fence', create)).toThrow(/lowercase slug/);
    expect(() => defineGuard('custom', 'k', undefined as never)).toThrow(/create must be/);
  });

  it('refuses hooks without a check, or with a hook that is not a function', () => {
    const noCheck = defineGuard('custom', 'no-check', () => ({}) as never);
    const badCommit = defineGuard('custom', 'bad-commit', () => ({
      check: () => undefined,
      commit: 'yes' as never,
    }));

    expect(() => new SensitiveString(CANARY, 'sensitive', 'x', { guards: [noCheck] })).toThrow(
      /need a check\(\) function/
    );
    expect(() => new SensitiveString(CANARY, 'sensitive', 'x', { guards: [badCommit] })).toThrow(
      /commit must be a function/
    );
  });

  it('copies the hooks, so a module that kept the object cannot swap one later', () => {
    const log: string[] = [];
    const hooks = { check: () => void log.push('original') };
    const spec = defineGuard('custom', 'swappable', () => hooks);
    const value = new SensitiveString(CANARY, 'sensitive', 'x', { guards: [spec] });

    hooks.check = () => {
      throw new Error('swapped');
    };

    expect(value.reveal()).toBe(CANARY);
    expect(log).toEqual(['original']);
  });
});

describe('the gate runs guards by slot', () => {
  it('in slot order, whatever order the guards were passed in', () => {
    const log: string[] = [];
    const guards = [...GUARD_SLOTS].reverse().map((slot) => recording(slot, `in-${slot}`, log));
    const value = new SensitiveString(CANARY, 'sensitive', 'ordered', { guards });

    value.reveal();

    expect(log).toEqual([
      ...GUARD_SLOTS.map((slot) => `in-${slot}:check:expose`),
      ...GUARD_SLOTS.map((slot) => `in-${slot}:commit:expose`),
    ]);
  });

  it('reports the earlier slot when two guards refuse, whatever order they were passed in', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'two-refuse', {
      guards: [
        recording('budget', 'late', log, () => true),
        recording('custom', 'early', log, () => true),
      ],
    });

    expect(caught(() => value.reveal())).toMatchObject({ kind: 'early', slot: 'custom' });
    expect(log).toEqual(['early:check:expose']);
  });

  it('within a slot, in the order the value adopted them', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'adopted', {
      guards: [recording('custom', 'b', log), recording('custom', 'a', log)],
    });

    value.reveal();

    expect(log.filter((entry) => entry.includes(':check:'))).toEqual([
      'b:check:expose',
      'a:check:expose',
    ]);
  });

  it('after the built-in check of the same slot', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'after-built-in', {
      ttl: 1_000,
      guards: [recording('expired', 'also-expired', log, () => true)],
    });
    vi.advanceTimersByTime(2_000);

    expect(caught(() => value.reveal())).toBeInstanceOf(ExpiredSensitiveValueError);
    expect(log).toEqual([]);
  });

  it('puts custom after the release and before the built-in budget', () => {
    const log: string[] = [];
    const unreleased = new SensitiveString(CANARY, 'sensitive', 'unreleased', {
      releasedBy: new Promise<boolean>(() => undefined),
      guards: [recording('custom', 'custom', log, () => true)],
    });
    const custom = armable('custom', 'armed');
    const spent = new SensitiveString(CANARY, 'sensitive', 'spent', {
      maxReveals: 1,
      guards: [custom.spec],
    });
    spent.reveal();
    custom.arm();

    expect(caught(() => unreleased.reveal())).toBeInstanceOf(UnreleasedSensitiveValueError);
    expect(caught(() => spent.reveal())).toMatchObject({ kind: 'armed', slot: 'custom' });
  });

  it('puts the built-in budget ahead of a guard in the budget slot', () => {
    const budget = armable('budget', 'guard-budget');
    const value = new SensitiveString(CANARY, 'sensitive', 'budget-slot', {
      maxReveals: 1,
      guards: [budget.spec],
    });
    value.reveal();
    budget.arm();

    expect(caught(() => value.reveal())).toBeInstanceOf(RevealLimitExceededError);
  });

  it('refuses a guarded value through the revocation, the environment and the clear as before', () => {
    const log: string[] = [];
    const guards = [recording('revoked', 'r', log), recording('environment', 'e', log)];
    setEnvironmentInfo({ environment: 'production' });
    const revoked = new SensitiveString(CANARY, 'sensitive', 'guarded-revoked', { guards });
    const restricted = new SensitiveString(CANARY, 'sensitive', 'guarded-restricted', {
      guards,
      restrictions: { allowedEnvironments: ['staging'] },
    });
    const cleared = new SensitiveString(CANARY, 'sensitive', 'guarded-cleared', { guards });
    revokeByLabel('guarded-revoked', 'compromised');
    cleared.clear();

    expect(caught(() => revoked.reveal())).toBeInstanceOf(RevokedSensitiveValueError);
    expect(caught(() => restricted.reveal())).toBeInstanceOf(EnvironmentRestrictedError);
    expect(caught(() => cleared.reveal())).toBeInstanceOf(ClearedSensitiveValueError);
    expect(log).toEqual(['r:check:expose']);
  });
});

describe('a refused access is not a reveal', () => {
  it('a guard refusal reaches neither the policy nor the audit hook, and commits nothing', () => {
    const log: string[] = [];
    recordingPolicy(log);
    const value = new SensitiveString(CANARY, 'sensitive', 'refused', {
      guards: [
        recording('revoked', 'passes', log),
        recording('custom', 'refuses', log, () => true),
      ],
    });

    const error = caught(() => value.reveal(auditing(log)));

    expect(error).toBeInstanceOf(TestRefusal);
    expect(error).toBeInstanceOf(GuardRefusal);
    expect(String((error as Error).message)).not.toContain(CANARY);
    expect(log).toEqual(['passes:check:expose', 'refuses:check:expose']);
  });

  it('commits after the policy and the audit hook, and not when either refuses', () => {
    const log: string[] = [];
    const guards = [recording('custom', 'g', log)];

    recordingPolicy(log);
    new SensitiveString(CANARY, 'sensitive', 'ok', { guards }).reveal(auditing(log));
    expect(log).toEqual(['g:check:expose', 'policy:expose', 'audit:reveal', 'g:commit:expose']);

    log.length = 0;
    recordingPolicy(log, () => true);
    caught(() => new SensitiveString(CANARY, 'sensitive', 'no', { guards }).reveal(auditing(log)));
    expect(log).toEqual(['g:check:expose', 'policy:expose']);

    log.length = 0;
    recordingPolicy(log);
    caught(() =>
      new SensitiveString(CANARY, 'sensitive', 'no', { guards }).reveal(auditing(log, true))
    );
    expect(log).toEqual(['g:check:expose', 'policy:expose', 'audit:reveal']);
  });

  it('hands equals() to every guard as a comparison, with no audit record', () => {
    const log: string[] = [];
    recordingPolicy(log);
    const value = new SensitiveString(CANARY, 'sensitive', 'compare', {
      guards: [recording('custom', 'g', log)],
    });

    expect(value.equals(CANARY, auditing(log))).toBe(true);
    expect(log).toEqual(['g:check:compare', 'policy:compare', 'g:commit:compare']);
  });

  it('hands each guard the context the access runs under', () => {
    const seen: (RevealContext | undefined)[] = [];
    const spec = defineGuard('custom', 'context', () => ({
      check: (_access, ctx, label) => {
        seen.push(ctx);
        expect(label).toBe('ctx');
      },
    }));
    const ctx: RevealContext = { name: 'explicit' };

    new SensitiveString(CANARY, 'sensitive', 'ctx', { guards: [spec] }).reveal(ctx);
    new SensitiveString(CANARY, 'sensitive', 'ctx', { guards: [spec] }).reveal();

    expect(seen).toEqual([ctx, undefined]);
  });
});

describe('guards belong to values', () => {
  it('calls check() and commit() on the object create() returned, so a class guard works', () => {
    const seen: string[] = [];
    class Counted {
      readonly seen = seen;
      check(access: GuardAccess) {
        this.seen.push(`check:${access}`);
      }
      commit(access: GuardAccess) {
        this.seen.push(`commit:${access}`);
      }
    }
    const spec = defineGuard('custom', 'counted', () => new Counted());
    const value = new SensitiveString(CANARY, 'sensitive', 'this', { guards: [spec] });

    expect(value.reveal()).toBe(CANARY);
    expect(value.equals(CANARY)).toBe(true);
    expect(seen).toEqual(['check:expose', 'commit:expose', 'check:compare', 'commit:compare']);
  });

  it('creates a fresh guard per value from one spec', () => {
    const first = new SensitiveString(CANARY, 'sensitive', 'first', { guards: [singleUse] });
    const second = new SensitiveString(CANARY, 'sensitive', 'second', { guards: [singleUse] });

    expect(first.reveal()).toBe(CANARY);
    expect(caught(() => first.reveal())).toBeInstanceOf(TestRefusal);
    expect(second.reveal()).toBe(CANARY);
    expect(added(first)[0]?.guard).not.toBe(added(second)[0]?.guard);
  });

  it('shares a guard with every derivative, which spends it for the source', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'shared', { guards: [singleUse] });
    const derived = value.substring(0, 6);

    expect(caught(() => value.reveal())).toBeInstanceOf(TestRefusal);
    expect(caught(() => derived.reveal())).toBeInstanceOf(TestRefusal);
    expect(added(derived)).toEqual([{ guard: added(value)[0]?.guard, owned: false }]);
    expect(added(value)[0]?.owned).toBe(true);
  });

  it('runs and commits a guard two sources share once', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'dedup', {
      guards: [recording('custom', 'g', log)],
    });
    const joined = value.substring(0, 3).concat(value.substring(3));
    log.length = 0;

    expect(joined.reveal()).toBe(CANARY);
    expect(log).toEqual(['g:check:expose', 'g:commit:expose']);
    expect(guardsOf(joined).map(({ guard }) => guard.kind)).toEqual(['revocation', 'g']);
  });

  it('takes the union of two sources, in slot order', () => {
    const log: string[] = [];
    const a = new SensitiveString('a', 'sensitive', 'a', {
      guards: [recording('budget', 'a', log)],
    });
    const b = new SensitiveString('b', 'sensitive', 'b', {
      guards: [recording('custom', 'b', log)],
    });
    const joined = a.concat(b);

    // Each source's revocation guard, in the order they were joined, ahead of
    // every other slot.
    expect(guardsOf(joined).map(({ guard }) => guard.kind)).toEqual([
      'revocation',
      'revocation',
      'b',
      'a',
    ]);
  });

  it('refuses a handle in a constructor, so holding one grants nothing', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'handle', { guards: [singleUse] });
    const entries = guardsOf(value);
    const handle = entries[1]!.guard;

    expect(Object.isFrozen(entries)).toBe(true);
    expect(Object.isFrozen(entries[0])).toBe(true);
    expect(Object.keys(handle)).toEqual([]);
    expect([handle.slot, handle.kind]).toEqual(['budget', 'single-use']);
    expect(
      () =>
        new SensitiveString(CANARY, 'sensitive', 'copy', {
          guards: [handle as unknown as GuardSpec],
        })
    ).toThrow(/not a guard handle/);
    expect(
      () =>
        new SensitiveString(CANARY, 'sensitive', 'forged', {
          guards: [{ slot: 'custom', kind: 'forged' } as unknown as GuardSpec],
        })
    ).toThrow(/spec from defineGuard/);
  });

  // Neither a handle nor a spec is frozen, so either can be given an own
  // `kind` or `slot`. Each kind's group is chosen by the kind the guard was
  // made with: one read off the object would let a caller relabel a guard as
  // the budget, which drops from `serialize()`, and send the value without it.
  it('decides nothing from a kind or slot written over a handle or a spec', () => {
    const fence = () => defineGuard('custom', 'geo-fence', () => ({ check() {} }));
    const relabel = (target: object): void => {
      Object.defineProperty(target, 'kind', { value: 'budget' });
      Object.defineProperty(target, 'slot', { value: 'budget' });
    };

    const spec = fence();
    relabel(spec);
    const fromSpec = new SensitiveString(CANARY, 'sensitive', 'spec', { guards: [spec] });
    const made = added(fromSpec)[0]!.guard;

    expect([made.slot, made.kind]).toEqual(['custom', 'geo-fence']);
    expect(() => fromSpec.serialize()).toThrow(UnserializableGuardError);

    const value = new SensitiveString(CANARY, 'sensitive', 'handle', { guards: [fence()] });
    const handle = added(value)[0]!.guard;
    relabel(handle);

    expect(handle.kind).toBe('budget');
    expect(added(value)[0]!.guard).toBe(handle);
    expect(() => value.serialize()).toThrow(UnserializableGuardError);
    expect(value.revealsRemaining).toBeUndefined();

    let leaked = '';
    try {
      value.serialize();
    } catch (error) {
      leaked = String(error) + JSON.stringify(error);
    }
    expect(leaked).not.toContain(CANARY);

    // Relabeled as the expiry, a spec is not handed to the ttl kind's shape(),
    // and its handle is not the guard renew() moves.
    const planRenewal = vi.fn((): RenewalPlan => ({
      details: {
        operation: 'renew',
        previousExpiresAt: START.toISOString(),
        expiresAt: START.toISOString(),
        renewalCount: 1,
      },
      commit() {},
    }));
    const renewable = defineGuard('custom', 'lease', () => ({ check() {}, planRenewal }));
    Object.defineProperty(renewable, 'kind', { value: 'ttl' });
    const leased = new SensitiveString(CANARY, 'sensitive', 'lease', { guards: [renewable] });
    const lease = added(leased)[0]!.guard;
    Object.defineProperty(lease, 'kind', { value: 'ttl' });

    expect(lease.kind).toBe('ttl');
    expect(() => leased.renew(60_000)).toThrow(RenewalNotAllowedError);
    expect(planRenewal).not.toHaveBeenCalled();
  });
});

describe('the guards option', () => {
  it.each([
    ['a Set', new Set([defineGuard('custom', 'set', () => ({ check() {} }))])],
    ['an empty string', ''],
    ['an array-like', { length: 0 }],
  ])('refuses %s, which is not an array', (_shape, guards) => {
    expect(() => new SensitiveString(CANARY, 'sensitive', 'g', { guards } as never)).toThrow(
      /guards must be an array of guard specs/
    );
  });
});

describe('renewGuard', () => {
  it('refuses a malformed plan before the policy or the audit sees the renewal', () => {
    const log: string[] = [];
    recordingPolicy(log);
    const planless = defineGuard('custom', 'planless', () => ({
      check() {},
      // `details` and no `commit`: authorizing it would audit a renewal that
      // then fails to happen.
      planRenewal: () => ({ details: { operation: 'renew' } }) as unknown as RenewalPlan,
    }));
    const value = new SensitiveString(CANARY, 'sensitive', 'planless', { guards: [planless] });

    expect(() => renewGuard(value, added(value)[0]!.guard, 1_000, auditing(log))).toThrow(
      /planRenewal\(\) must return \{ details, commit \}/
    );
    expect(log).toEqual([]);
  });

  it("renews through the guard, in renew()'s order", () => {
    const log: string[] = [];
    recordingPolicy(log);
    const value = new SensitiveString(CANARY, 'sensitive', 'lease', {
      guards: [lease, recording('custom', 'c', log)],
    });
    const guard = guardsOf(value).find(({ guard }) => guard.kind === 'lease')!.guard;
    vi.advanceTimersByTime(800);

    renewGuard(value, guard, 1_000, auditing(log));
    vi.advanceTimersByTime(800);

    expect(value.reveal()).toBe(CANARY);
    expect(log.slice(0, 3)).toEqual(['c:check:renew', 'policy:renew', 'audit:renew']);
  });

  it('refuses a cleared value first, then a guard the value does not hold, then a derivative', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'lease', { guards: [lease] });
    const other = new SensitiveString(CANARY, 'sensitive', 'other', { guards: [lease] });
    const guard = added(value)[0]!.guard;
    const derived = value.substring(0, 4);

    expect(() => renewGuard(value, added(other)[0]!.guard, 1_000, undefined)).toThrow(
      /not one of this value's guards/
    );
    expect(caught(() => renewGuard(derived, guard, 1_000, undefined))).toMatchObject({
      constructor: RenewalNotAllowedError,
      reason: 'derived',
    });

    derived.clear();
    expect(caught(() => renewGuard(derived, guard, 1_000, undefined))).toBeInstanceOf(
      ClearedSensitiveValueError
    );
  });

  it('refuses a revoked value and a guard refusing renew before the plan, and never audits', () => {
    const log: string[] = [];
    recordingPolicy(log);
    const revoked = new SensitiveString(CANARY, 'sensitive', 'lease-revoked', { guards: [lease] });
    const held = new SensitiveString(CANARY, 'sensitive', 'lease-held', {
      guards: [lease, recording('custom', 'no-renew', log, (access) => access === 'renew')],
    });
    revokeByLabel('lease-revoked', 'compromised');

    expect(
      caught(() => renewGuard(revoked, added(revoked)[0]!.guard, 1_000, auditing(log)))
    ).toBeInstanceOf(RevokedSensitiveValueError);
    expect(
      caught(() => renewGuard(held, added(held)[0]!.guard, 1_000, auditing(log)))
    ).toMatchObject({ kind: 'no-renew' });
    expect(log).toEqual(['no-renew:check:renew']);
  });

  it('never audits a refused plan, and makes nothing when the policy or the audit refuses', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'lease', { guards: [lease] });
    const guard = added(value)[0]!.guard;

    recordingPolicy(log);
    expect(() => renewGuard(value, guard, -1, auditing(log))).toThrow(RangeError);
    expect(log).toEqual([]);

    recordingPolicy(log, () => true);
    expect(() => renewGuard(value, guard, 5_000, auditing(log))).toThrow(/policy refused renew/);

    recordingPolicy(log);
    expect(() => renewGuard(value, guard, 5_000, auditing(log, true))).toThrow(/audit sink down/);

    vi.advanceTimersByTime(1_500);
    expect(caught(() => value.reveal())).toMatchObject({ kind: 'lease' });
  });

  it('refuses a guard with nothing to renew', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'plain', { guards: [singleUse] });

    expect(() => renewGuard(value, added(value)[0]!.guard, 1, undefined)).toThrow(
      /nothing to renew/
    );
  });

  it('holds renew() to a guard that refuses renewal', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'ttl', {
      ttl: 60_000,
      allowRenewal: true,
      guards: [recording('custom', 'no-renew', log, (access) => access === 'renew')],
    });
    const before = value.expiresAt?.getTime();

    expect(caught(() => value.renew(1_000))).toMatchObject({ kind: 'no-renew' });
    expect(value.expiresAt?.getTime()).toBe(before);
  });
});

describe('a guard on the wire', () => {
  it('refuses serialize() before reading, so the refusal is not a reveal', () => {
    const log: string[] = [];
    const value = new SensitiveString(CANARY, 'sensitive', 'wire', {
      guards: [singleUse, recording('custom', 'geo-fence', log)],
    });

    const error = caught(() => value.serialize(auditing(log)));

    expect(error).toMatchObject({
      constructor: UnserializableGuardError,
      code: 'unserializable-guard',
      kinds: ['geo-fence', 'single-use'],
      label: 'wire',
    });
    expect(String((error as Error).message)).not.toContain(CANARY);
    expect(log).toEqual([]);
  });

  it('refuses serialize() of a derivative that only shares the guard', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'wire', { guards: [singleUse] });

    expect(caught(() => value.substring(0, 4).serialize())).toBeInstanceOf(
      UnserializableGuardError
    );
  });

  it('refuses the worker handoff, naming the guard', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'handoff', { guards: [singleUse] });

    const error = caught(() => toWorkerPayload({ token: value }));

    expect(error).toMatchObject({
      constructor: UnshareableConstraintError,
      key: 'token',
      constraints: ['guards'],
    });
    expect(String((error as Error).message)).toMatch(
      /a guard whose class has no guard kind for it/
    );
    expect(String((error as Error).message)).not.toMatch(/reveal limit/);
  });
});

describe('policyOf', () => {
  it('is a frozen copy of the policy the value is read under', () => {
    const value = new SensitiveString(CANARY, 'credential', 'policy');
    const policy = policyOf(value);

    expect(Object.isFrozen(policy)).toBe(true);
    expect(policy).toEqual(getPolicy('credential'));
    expect(policy).not.toBe(getPolicy('credential'));
  });
});

describe('a value with no guards', () => {
  it('lists only its revocation guard and serializes as before', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'plain');

    expect(guardsOf(value).map(({ guard, owned }) => [guard.slot, guard.kind, owned])).toEqual([
      ['revoked', 'revocation', true],
    ]);
    expect(value.serialize()).toEqual({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'plain',
    });
  });

  it('accepts an empty guard list', () => {
    expect(new SensitiveString(CANARY, 'sensitive', 'empty', { guards: [] }).reveal()).toBe(CANARY);
  });
});

describe("the README's example", () => {
  class OutsideHoursError extends GuardRefusal {
    override readonly name = 'OutsideHoursError';
    override readonly code = 'outside-hours';
    override readonly slot = 'custom' as const;
  }

  const businessHours = defineGuard('custom', 'business-hours', () => ({
    check(access) {
      const hour = new Date().getUTCHours();
      if (access === 'expose' && (hour < 8 || hour >= 18)) {
        throw new OutsideHoursError('Readable between 08:00 and 18:00 UTC only');
      }
    },
  }));

  it('reads in hours, refuses out of them, and still compares', () => {
    const token = new SensitiveString(CANARY, 'credential', 'payroll_token', {
      guards: [businessHours],
    });

    expect(token.reveal()).toBe(CANARY);

    vi.setSystemTime(new Date('2026-12-10T22:00:00.000Z'));
    const error = caught(() => token.reveal());

    expect(error).toMatchObject({ code: 'outside-hours', slot: 'custom' });
    expect(error).toBeInstanceOf(GuardRefusal);
    expect(token.equals(CANARY)).toBe(true);
  });
});

describe('renewGuard() on a ttl guard', () => {
  it('refuses renewal options that are not an object, before anything changes', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'ttl', {
      ttl: 60_000,
      allowRenewal: true,
    });
    const ttl = guardsOf(value).find(({ guard }) => guard.kind === 'ttl')!.guard;
    const before = value.expiresAt?.getTime();

    expect(() =>
      renewGuard(value, ttl, { additionalTtl: 1_000, options: null }, undefined)
    ).toThrow("renewGuard: a 'ttl' guard's renewal options must be an object, received null");
    expect(value.expiresAt?.getTime()).toBe(before);
  });
});
