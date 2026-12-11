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

import { describe, expect, it } from 'vitest';
import {
  createSensitive,
  defineGuard,
  GuardRefusal,
  guardsOf,
  releaseGuard,
  releaseKind,
  SensitiveString,
  UnreleasedSensitiveValueError,
  UnserializableGuardError,
  type GuardKind,
  type GuardSlot,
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
