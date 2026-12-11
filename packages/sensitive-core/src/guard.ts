/**
 * The guard contracts: how a constraint on reading a value plugs into the gate
 * without the class importing it.
 *
 * A guard is one value's instance of a constraint, such as an expiry or a reveal
 * budget. It runs in a slot of the gate, and the slots run in an order this
 * module owns, never in the order guards were passed: a refusal from one slot
 * must keep reporting ahead of a refusal from a later one however the guards
 * were written. Within a slot, guards run in the order the value adopted them.
 *
 * Three objects, and the split between them is the security property:
 *
 * - A `GuardSpec` is a recipe. `defineGuard()` makes one, and a constructor
 *   creates a fresh guard from it for each value it builds, so one spec used for
 *   many values gives each its own state.
 * - A `Guard` is an opaque handle. Anyone may hold one, and holding one grants
 *   nothing: it has no hooks on it, and no constructor adopts one.
 * - `GuardHooks` are what the guard does. This module keeps them in a `WeakMap`
 *   that only the class reads, so nobody who holds a value can run a guard's
 *   `commit()` and spend its budget without the policy and the audit hook.
 *
 * Today's built-in constraints still run inside the class, each in the slot
 * named after it. A guard passed through `guards` runs after the built-in check
 * of its slot.
 */

import type { RevealContext, RevealDetails } from './types.js';

/** What the gate is being asked for. A renewal reads no value. */
export type GuardAccess = 'compare' | 'expose' | 'renew';

/**
 * The slots of the gate, in the order they run. Closed: a guard picks one of
 * these, never a position.
 *
 * `custom` is for a guard this package does not ship. It runs after the checks
 * of where and by whom, and before the budget, so a spent budget is still the
 * last refusal reported.
 */
export const GUARD_SLOTS = Object.freeze([
  'revoked',
  'expired',
  'environment',
  'destination',
  'release',
  'custom',
  'budget',
] as const);

export type GuardSlot = (typeof GUARD_SLOTS)[number];

/** A renewal a guard has decided on and not yet made. */
export interface RenewalPlan {
  /** What the audit hook records for the renewal. */
  readonly details: RevealDetails;
  /** Make the renewal. Runs after the policy and the audit hook, and only then. */
  commit(): void;
}

/** What a guard does. Kept where only the class reads it. */
export interface GuardHooks {
  /**
   * Refuse by throwing, preferably a `GuardRefusal`. Runs for every access,
   * and the guard decides what each one means to it: most constraints on
   * reading pass a `'renew'`, and most constraints on disclosure pass a
   * `'compare'`.
   */
  check(access: GuardAccess, ctx: RevealContext | undefined, label: string | undefined): void;
  /**
   * After the policy and the audit hook have let the access through: charge a
   * budget, record a use. Not run for an access any check refused.
   */
  commit?(access: GuardAccess): void;
  /**
   * Decide a renewal without making it. May throw to refuse, and must change
   * nothing: the policy and the audit hook have not been asked yet.
   */
  planRenewal?(request: unknown): RenewalPlan;
}

// Type-only brands. The two objects have the same runtime shape, and without
// these a handle would type-check wherever a spec is expected; the constructor
// refuses one at runtime either way, and this moves the mistake into the editor.
declare const guardBrand: unique symbol;
declare const specBrand: unique symbol;

/** An opaque handle on one value's guard. Carries no hooks and grants nothing. */
export interface Guard {
  readonly slot: GuardSlot;
  readonly kind: string;
  readonly [guardBrand]: true;
}

/** A recipe for a guard. A constructor creates a fresh guard from it per value. */
export interface GuardSpec {
  readonly slot: GuardSlot;
  readonly kind: string;
  readonly [specBrand]: true;
}

/** A guard on a value, as `guardsOf()` lists it. */
export interface GuardEntry {
  readonly guard: Guard;
  /** Whether the value owns the guard, rather than sharing it with a source it was derived from. */
  readonly owned: boolean;
}

/** A guard with its hooks, as the class holds it. Never handed out. */
export interface ResolvedGuard {
  readonly handle: Guard;
  readonly hooks: GuardHooks;
  /**
   * For a built-in kind that checks its guards together: on the first of them
   * the check of all of them, and `null` on the rest, which that check has
   * answered for. `undefined` for every other guard, whose own `check()` runs,
   * called on its hooks object so a method that reads `this` still works.
   */
  readonly group:
    | ((access: GuardAccess, ctx: RevealContext | undefined, label: string | undefined) => void)
    | null
    | undefined;
}

/**
 * A check over all of one value's guards of a built-in kind at once, for a
 * kind whose answer depends on them together: a reveal budget reports a spent
 * lifetime limit ahead of any rate limit, and the longest wait of all its rate
 * limits, which no single guard knows.
 */
export type GroupCheck = (
  guards: readonly Guard[],
  access: GuardAccess,
  ctx: RevealContext | undefined,
  label: string | undefined
) => void;

const creators = new WeakMap<GuardSpec, (handle: Guard) => GuardHooks>();
const hooksOf = new WeakMap<Guard, GuardHooks>();

const SLOT_ORDER: ReadonlyMap<GuardSlot, number> = new Map(
  GUARD_SLOTS.map((slot, index) => [slot, index])
);

const KIND = /^[a-z][a-z0-9-]*$/;

/**
 * The kinds of the package's own guards. `defineGuard()` refuses them, so a
 * guard from elsewhere can neither pass for one of them nor be sent or rebuilt
 * by the package's kind of that name.
 */
export const BUILTIN_GUARD_KINDS: ReadonlySet<string> = new Set([
  'revocation',
  'ttl',
  'environment',
  'destination',
  'release',
  'budget',
]);

/** Specs and handles of the package's own guards, which run first in their slot. */
const builtinSpecs = new WeakSet<GuardSpec>();
const builtinHandles = new WeakSet<Guard>();

/** The group check of a built-in spec, and of each handle created from one. */
const specGroups = new WeakMap<GuardSpec, GroupCheck>();
const handleGroups = new WeakMap<Guard, GroupCheck>();

/**
 * Define a guard: a slot, a kind and a function that creates one value's hooks.
 *
 * `create` runs once for every value built from the spec, with that value's
 * handle, so a module can keep the value's state in a `WeakMap` keyed by it.
 *
 * @param slot - Where in the gate the guard runs.
 * @param kind - A stable, loggable name for this kind of guard, such as `geo-fence`. The kinds
 *   of the package's own guards are refused.
 * @param create - Builds the hooks for one value's guard.
 */
export function defineGuard(
  slot: GuardSlot,
  kind: string,
  create: (handle: Guard) => GuardHooks
): GuardSpec {
  if (!SLOT_ORDER.has(slot)) {
    throw new TypeError(
      `defineGuard: slot must be one of ${GUARD_SLOTS.join(', ')}, received ${String(slot)}`
    );
  }

  if (typeof kind !== 'string' || !KIND.test(kind)) {
    throw new TypeError(
      'defineGuard: kind must be a lowercase slug such as "ttl" or "geo-fence", received ' +
        (typeof kind === 'string' ? JSON.stringify(kind) : typeof kind)
    );
  }

  if (BUILTIN_GUARD_KINDS.has(kind)) {
    throw new TypeError(
      `defineGuard: '${kind}' is the kind of one of the package's own guards; name yours ` +
        'something else, such as "my-' +
        kind +
        '"'
    );
  }

  return makeSpec(slot, kind, create);
}

/**
 * `defineGuard()` for the package's own guards: a reserved kind, and a guard
 * that runs ahead of every other in its slot, where the built-in check of the
 * slot ran before the check became a guard.
 *
 * @internal
 */
export function defineBuiltinGuard(
  slot: GuardSlot,
  kind: string,
  create: (handle: Guard) => GuardHooks,
  group?: GroupCheck
): GuardSpec {
  const spec = makeSpec(slot, kind, create);
  builtinSpecs.add(spec);

  if (group !== undefined) {
    specGroups.set(spec, group);
  }

  return spec;
}

function makeSpec(slot: GuardSlot, kind: string, create: (handle: Guard) => GuardHooks): GuardSpec {
  if (typeof create !== 'function') {
    throw new TypeError('defineGuard: create must be a function that returns the guard hooks');
  }

  const spec = Object.freeze({ slot, kind }) as unknown as GuardSpec;
  creators.set(spec, create);
  return spec;
}

/** Whether `value` is a spec `defineGuard()` made. */
export function isGuardSpec(value: unknown): value is GuardSpec {
  return typeof value === 'object' && value !== null && creators.has(value as GuardSpec);
}

/**
 * Check the list a caller passed as `guards`: an array of specs, and no handle.
 * `undefined` is the empty list.
 */
export function requireSpecs(specs: unknown): readonly GuardSpec[] {
  if (specs === undefined) {
    return NO_GUARDS as unknown as readonly GuardSpec[];
  }

  if (!Array.isArray(specs)) {
    throw new TypeError('SensitiveString: guards must be an array of guard specs');
  }

  for (const spec of specs as readonly unknown[]) {
    if (!isGuardSpec(spec)) {
      throw new TypeError(
        hooksOf.has(spec as Guard)
          ? 'SensitiveString: guards takes specs from defineGuard(), not a guard handle; ' +
              'a guard belongs to the value it was created for and its derivatives'
          : 'SensitiveString: every entry in guards must be a spec from defineGuard()'
      );
    }
  }

  return specs as readonly GuardSpec[];
}

/**
 * Create one value's guards from the specs its constructor was given.
 *
 * Refuses anything that is not a spec, a handle included: only derivation
 * adopts a guard that already exists, because a constructor that adopted a
 * handle would let whoever held it share the guard's budget with a value of
 * their own making.
 */
export function createGuards(specs: unknown): readonly Guard[] {
  const list = requireSpecs(specs);

  if (list.length === 0) {
    return NO_GUARDS;
  }

  const guards: Guard[] = [];

  for (const spec of list) {
    const create = creators.get(spec)!;
    const handle = Object.freeze({ slot: spec.slot, kind: spec.kind }) as unknown as Guard;
    hooksOf.set(handle, requireHooks(create(handle), spec.kind));

    if (builtinSpecs.has(spec)) {
      builtinHandles.add(handle);

      const group = specGroups.get(spec);

      if (group !== undefined) {
        handleGroups.set(handle, group);
      }
    }
    guards.push(handle);
  }

  return Object.freeze(guards);
}

function requireHooks(hooks: unknown, kind: string): GuardHooks {
  if (typeof hooks !== 'object' || hooks === null) {
    throw new TypeError(`defineGuard('${kind}'): create must return an object of hooks`);
  }

  const { check, commit, planRenewal } = hooks as Partial<Record<keyof GuardHooks, unknown>>;

  if (typeof check !== 'function') {
    throw new TypeError(`defineGuard('${kind}'): the hooks need a check() function`);
  }

  for (const [name, hook] of [
    ['commit', commit],
    ['planRenewal', planRenewal],
  ] as const) {
    if (hook !== undefined && typeof hook !== 'function') {
      throw new TypeError(`defineGuard('${kind}'): ${name} must be a function when given`);
    }
  }

  // A copy, so a guard module that kept the object cannot swap a hook after
  // the value adopted it. Each hook is bound to the object create() returned,
  // so a guard written as a class, or as methods over its own fields, reads
  // its state through `this` as it would anywhere else.
  const bind = <F>(hook: unknown): F => (hook as (...args: never[]) => unknown).bind(hooks) as F;

  return Object.freeze({
    check: bind<GuardHooks['check']>(check),
    ...(commit === undefined ? {} : { commit: bind<NonNullable<GuardHooks['commit']>>(commit) }),
    ...(planRenewal === undefined
      ? {}
      : { planRenewal: bind<NonNullable<GuardHooks['planRenewal']>>(planRenewal) }),
  });
}

export const NO_GUARDS: readonly Guard[] = Object.freeze([]);
export const NO_RESOLVED_GUARDS: readonly ResolvedGuard[] = Object.freeze([]);

/**
 * The guards of a value, in the order the gate runs them: by slot, then in the
 * order the value adopted them. Computed once, when a value adopts its states.
 *
 * Takes the guards of each state. No deduplication here: a guard belongs to the
 * one state it was created for, and a derivative already holds each state once.
 */
export function orderGuards(groups: readonly (readonly Guard[])[]): readonly ResolvedGuard[] {
  let resolved: ResolvedGuard[] | undefined;

  for (const group of groups) {
    for (const handle of group) {
      const hooks = hooksOf.get(handle)!;
      (resolved ??= []).push({ handle, hooks, group: undefined });
    }
  }

  if (resolved === undefined) {
    return NO_RESOLVED_GUARDS;
  }

  // Stable, so guards within a slot keep the order the value adopted them in,
  // except that the package's own run first, across every state: the built-in
  // check of a slot ran ahead of its guards before it became one.
  resolved.sort(
    (a, b) =>
      SLOT_ORDER.get(a.handle.slot)! - SLOT_ORDER.get(b.handle.slot)! ||
      Number(!builtinHandles.has(a.handle)) - Number(!builtinHandles.has(b.handle))
  );

  return Object.freeze(groupChecks(resolved));
}

/**
 * Give the first guard of each grouped kind the check of all of them, and the
 * rest none, so the gate asks the kind once.
 */
function groupChecks(resolved: ResolvedGuard[]): readonly ResolvedGuard[] {
  let members: Map<string, Guard[]> | undefined;

  for (const { handle } of resolved) {
    if (handleGroups.has(handle)) {
      members ??= new Map<string, Guard[]>();
      const list = members.get(handle.kind);

      if (list === undefined) {
        members.set(handle.kind, [handle]);
      } else {
        list.push(handle);
      }
    }
  }

  const found = members;

  if (found === undefined) {
    return resolved;
  }

  const seen = new Set<string>();

  return resolved.map((guard) => {
    const group = handleGroups.get(guard.handle);

    if (group === undefined) {
      return guard;
    }

    if (seen.has(guard.handle.kind)) {
      return { ...guard, group: null };
    }

    seen.add(guard.handle.kind);
    const all = Object.freeze(found.get(guard.handle.kind)!);

    return {
      ...guard,
      group: (access: GuardAccess, ctx: RevealContext | undefined, label: string | undefined) => {
        group(all, access, ctx, label);
      },
    };
  });
}

/** Run the checks of one slot. */
export function checkSlot(
  guards: readonly ResolvedGuard[],
  slot: GuardSlot,
  access: GuardAccess,
  ctx: RevealContext | undefined,
  label: string | undefined
): void {
  for (const guard of guards) {
    if (guard.handle.slot === slot) {
      if (guard.group === undefined) {
        guard.hooks.check(access, ctx, label);
      } else {
        guard.group?.(access, ctx, label);
      }
    }
  }
}

/** Which commits a call runs: the class charges its own budget between the two. */
export type CommitPhase = (slot: GuardSlot) => boolean;

export const BEFORE_BUDGET: CommitPhase = (slot) => slot !== 'budget';
export const BUDGET_ONLY: CommitPhase = (slot) => slot === 'budget';

/** Run the commits of the guards a phase selects, in gate order. */
export function commitGuards(
  guards: readonly ResolvedGuard[],
  access: GuardAccess,
  phase: CommitPhase
): void {
  for (const guard of guards) {
    if (phase(guard.handle.slot)) {
      guard.hooks.commit?.(access);
    }
  }
}

/** The hooks of one guard, for `renewGuard()`. */
export function hooksFor(guard: Guard): GuardHooks | undefined {
  return hooksOf.get(guard);
}
