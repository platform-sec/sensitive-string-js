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
 * - `GuardHooks` are what the guard does. This module keeps them in a private
 *   field of the handle that only it reads, and hands them only to the class,
 *   so nobody who holds a value can run a guard's `commit()` and spend its
 *   budget without the policy and the audit hook.
 *
 * The package's own constraints become guards of reserved kinds, made with
 * `defineBuiltinGuard()`, and run ahead of every other guard in their slot,
 * where the built-in check ran when it was inline. Those not yet moved still
 * run inside the class, ahead of the guards of their slot.
 */

import type { RevealContext, RevealDetails, SensitivityClass, SensitivityPolicy } from './types.js';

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
  /** One of the package's own, which runs ahead of the rest of its slot. */
  readonly builtin: boolean;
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
 * A check over the hooks of all of one value's guards of a built-in kind at
 * once, which carry each guard's state, for a
 * kind whose answer depends on them together: a reveal budget reports a spent
 * lifetime limit ahead of any rate limit, and the longest wait of all its rate
 * limits, which no single guard knows.
 */
export type GroupCheck = (
  hooks: readonly GuardHooks[],
  access: GuardAccess,
  ctx: RevealContext | undefined,
  label: string | undefined
) => void;

/**
 * What this module knows of a spec: how to create one value's hooks, and, for
 * the package's own, that it is built in and the check of its group. One entry
 * per spec rather than one map per fact, because a value with an option set
 * makes a spec for it on every construction.
 */
interface SpecRecord {
  readonly create: (handle: Guard, context: BuiltinContext) => GuardHooks;
  readonly builtin: boolean;
  readonly group: GroupCheck | undefined;
}

/** What this module knows of a handle, likewise in one entry. */
interface HandleRecord {
  readonly hooks: GuardHooks;
  readonly builtin: boolean;
  readonly group: GroupCheck | undefined;
}

/**
 * What a built-in guard's `create` is told of the value it is made for, which a
 * caller's guard is not: the class, the policy the value is read under, and its
 * label. An expiry needs all three to decide its deadline at construction.
 *
 * @internal
 */
export interface BuiltinContext {
  readonly klass: SensitivityClass;
  readonly policy: SensitivityPolicy;
  readonly label: string | undefined;
}

/**
 * Passed to the two constructors below, so that neither can be called from
 * outside this module through an instance's `constructor` property.
 */
const MINT = Symbol('guard');

/**
 * A spec. The record is a private field rather than a `WeakMap` entry: a value
 * with an option set makes a spec on every construction, and a `WeakMap` with
 * an entry per value is paid again by every collection that has to trace it.
 */
class GuardRecipe {
  readonly slot: GuardSlot;
  readonly kind: string;
  readonly #record: SpecRecord;

  constructor(mint: symbol, slot: GuardSlot, kind: string, record: SpecRecord) {
    if (mint !== MINT) {
      throw new TypeError('A guard spec is made by defineGuard()');
    }

    this.slot = slot;
    this.kind = kind;
    this.#record = record;
    Object.freeze(this);
  }

  static recordOf(value: unknown): SpecRecord | undefined {
    return typeof value === 'object' && value !== null && #record in value
      ? value.#record
      : undefined;
  }
}

/**
 * A handle. Its hooks sit in a private field that only this module reads, so
 * holding a handle still grants nothing. They are attached once, after
 * `create()` has been handed the handle and returned them.
 */
class GuardHandle {
  readonly slot: GuardSlot;
  readonly kind: string;
  #record: HandleRecord | undefined;

  constructor(mint: symbol, slot: GuardSlot, kind: string) {
    if (mint !== MINT) {
      throw new TypeError('A guard is created by the constructor of the value it guards');
    }

    this.slot = slot;
    this.kind = kind;
    this.#record = undefined;
    Object.freeze(this);
  }

  static attach(handle: GuardHandle, record: HandleRecord): void {
    handle.#record = record;
  }

  static recordOf(value: unknown): HandleRecord | undefined {
    return typeof value === 'object' && value !== null && #record in value
      ? value.#record
      : undefined;
  }
}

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

  return makeSpec(slot, kind, create, false, undefined);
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
  create: (handle: Guard, context: BuiltinContext) => GuardHooks,
  group?: GroupCheck
): GuardSpec {
  return makeSpec(slot, kind, create, true, group);
}

function makeSpec(
  slot: GuardSlot,
  kind: string,
  create: (handle: Guard, context: BuiltinContext) => GuardHooks,
  builtin: boolean,
  group: GroupCheck | undefined
): GuardSpec {
  if (typeof create !== 'function') {
    throw new TypeError('defineGuard: create must be a function that returns the guard hooks');
  }

  return new GuardRecipe(MINT, slot, kind, { create, builtin, group }) as unknown as GuardSpec;
}

/** Whether `value` is a spec `defineGuard()` made. */
export function isGuardSpec(value: unknown): value is GuardSpec {
  return typeof value === 'object' && value !== null && GuardRecipe.recordOf(value) !== undefined;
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
        GuardHandle.recordOf(spec) !== undefined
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
export function createGuards(specs: unknown, context: BuiltinContext): readonly Guard[] {
  const list = requireSpecs(specs);

  if (list.length === 0) {
    return NO_GUARDS;
  }

  const guards: Guard[] = [];

  for (const spec of list) {
    const { create, builtin, group } = GuardRecipe.recordOf(spec)!;
    const handle = new GuardHandle(MINT, spec.slot, spec.kind);
    // Only the package's own are told about the value: a caller's guard gets
    // its handle, and never the policy object, which it could change.
    const made = builtin
      ? create(handle as unknown as Guard, context)
      : (create as (handle: Guard) => GuardHooks)(handle as unknown as Guard);

    // The package's own hooks are taken as they are: each is a fresh object
    // nothing outside the package holds, so there is nobody to swap a hook,
    // and the copy would be paid on every construction.
    GuardHandle.attach(handle, {
      hooks: builtin ? made : requireHooks(made, spec.kind),
      builtin,
      group,
    });
    guards.push(handle as unknown as Guard);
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
  let grouped = false;

  for (const group of groups) {
    for (const handle of group) {
      const record = GuardHandle.recordOf(handle)!;
      grouped ||= record.group !== undefined;
      (resolved ??= []).push({
        handle,
        hooks: record.hooks,
        builtin: record.builtin,
        group: undefined,
      });
    }
  }

  if (resolved === undefined) {
    return NO_RESOLVED_GUARDS;
  }

  // Stable, so guards within a slot keep the order the value adopted them in,
  // except that the package's own run first, across every state: the built-in
  // check of a slot ran ahead of its guards before it became one.
  // The slot bits rise in gate order, so they order the slots as well.
  if (resolved.length > 1) {
    resolved.sort(
      (a, b) =>
        SLOT_BIT[a.handle.slot] - SLOT_BIT[b.handle.slot] || Number(!a.builtin) - Number(!b.builtin)
    );
  }

  return Object.freeze(grouped ? groupChecks(resolved) : resolved);
}

/**
 * Give the first guard of each grouped kind the check of all of them, and the
 * rest none, so the gate asks the kind once.
 */
function groupChecks(resolved: ResolvedGuard[]): readonly ResolvedGuard[] {
  // A value with one guard, the common case for an option: its group is itself.
  if (resolved.length === 1) {
    const only = resolved[0]!;
    const { group } = GuardHandle.recordOf(only.handle)!;
    const all = Object.freeze([only.hooks]);

    return [
      {
        ...only,
        group: (access: GuardAccess, ctx: RevealContext | undefined, label: string | undefined) => {
          group!(all, access, ctx, label);
        },
      },
    ];
  }

  const members = new Map<string, GuardHooks[]>();

  for (const { handle, hooks } of resolved) {
    if (GuardHandle.recordOf(handle)!.group !== undefined) {
      const list = members.get(handle.kind);

      if (list === undefined) {
        members.set(handle.kind, [hooks]);
      } else {
        list.push(hooks);
      }
    }
  }

  const seen = new Set<string>();

  return resolved.map((guard) => {
    const { group } = GuardHandle.recordOf(guard.handle)!;

    if (group === undefined) {
      return guard;
    }

    if (seen.has(guard.handle.kind)) {
      return { ...guard, group: null };
    }

    seen.add(guard.handle.kind);
    const all = Object.freeze(members.get(guard.handle.kind)!);

    return {
      ...guard,
      group: (access: GuardAccess, ctx: RevealContext | undefined, label: string | undefined) => {
        group(all, access, ctx, label);
      },
    };
  });
}

/** The bit of each slot in a value's slot set. */
export const SLOT_BIT: Readonly<Record<GuardSlot, number>> = Object.freeze({
  revoked: 1,
  expired: 2,
  environment: 4,
  destination: 8,
  release: 16,
  custom: 32,
  budget: 64,
});

/** Set when a value has a guard with a `commit()`. */
export const HAS_COMMIT = 128;

/**
 * The slots a value has guards in, and whether any has a commit, as bits. The
 * gate tests a bit before walking the list for a slot, so a guard costs only
 * the slot it is in, and a value with none costs one comparison per slot.
 */
export function slotsOf(guards: readonly ResolvedGuard[]): number {
  let slots = 0;

  for (const { handle, hooks } of guards) {
    slots |= SLOT_BIT[handle.slot];

    if (hooks.commit !== undefined) {
      slots |= HAS_COMMIT;
    }
  }

  return slots;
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

/**
 * The hooks of one of the package's own guards, which carry the guard's state
 * beside them, or `undefined` for any other guard. Lets a built-in module reach
 * a value's state through its handles without a `WeakMap` entry per value.
 *
 * @internal
 */
export function builtinHooksFor(guard: Guard): GuardHooks | undefined {
  const record = GuardHandle.recordOf(guard);
  return record?.builtin === true ? record.hooks : undefined;
}

/** The hooks of one guard, for `renewGuard()`. */
export function hooksFor(guard: Guard): GuardHooks | undefined {
  return GuardHandle.recordOf(guard)?.hooks;
}
