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
import type { RevocationLists } from './revocation-lists.js';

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

/**
 * A check over the hooks of all of one value's guards of a built-in kind at
 * once, which carry each guard's state, for a
 * kind whose answer depends on them together: a reveal budget reports a spent
 * lifetime limit ahead of any rate limit, and the longest wait of all its rate
 * limits, which no single guard knows.
 *
 * Handed the one guard's hooks, not an array, when the value has one guard of
 * the kind, which is nearly always: a value then builds no array for the check.
 */
export type GroupCheck = (
  hooks: GuardHooks | readonly GuardHooks[],
  access: GuardAccess,
  ctx: RevealContext | undefined,
  label: string | undefined
) => void;

/**
 * One value's guards of a grouped built-in kind: the check of the kind and the
 * hooks of every one of them, asked once, where the first of them stands.
 * Computed when the value adopts its guards, and only for a value with one.
 */
export interface GroupRun {
  readonly group: GroupCheck;
  readonly hooks: readonly GuardHooks[];
}

/**
 * How a built-in guard's hooks are made: from the value's handle and context,
 * and the data its spec was defined with, so a spec made per construction (one
 * per option set) is one object and not a closure over its options.
 */
type BuiltinCreate = (handle: Guard, context: BuiltinContext, data: unknown) => GuardHooks;

/**
 * What a built-in guard's `create` is told of the value it is made for, which a
 * caller's guard is not: the class, the policy the value is read under, its
 * label and its class's revocation lists. An expiry needs the first three to
 * decide its deadline at construction, a revocation guard the label and lists.
 *
 * @internal
 */
export interface BuiltinContext {
  readonly klass: SensitivityClass;
  readonly policy: SensitivityPolicy;
  readonly label: string | undefined;
  /** The revocation lists of the value's class, or `undefined` for none. */
  readonly revocations: RevocationLists | undefined;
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
 * Passed to the two constructors below, so that neither can be called from
 * outside this module through an instance's `constructor` property.
 */
const MINT = Symbol('guard');

// Assigned by the class's static block: the only reads of its private fields.
let isRecipe: (value: unknown) => value is GuardRecipe;
let specSlotOf: (spec: GuardRecipe) => GuardSlot;
let specKindOf: (spec: GuardRecipe) => string;
let createOf: (spec: GuardRecipe) => BuiltinCreate;
let builtinOf: (spec: GuardRecipe) => boolean;
let specGroupOf: (spec: GuardRecipe) => GroupCheck | undefined;
let dataOf: (spec: GuardRecipe) => unknown;

/**
 * A spec. What it knows sits in private fields rather than a `WeakMap` entry
 * or a record beside it: a value with an option set makes a spec on every
 * construction, and every object made for it is paid again by every
 * collection that has to trace it.
 */
class GuardRecipe {
  readonly #slot: GuardSlot;
  readonly #kind: string;
  readonly #create: BuiltinCreate;
  readonly #builtin: boolean;
  readonly #group: GroupCheck | undefined;
  readonly #data: unknown;

  constructor(
    mint: symbol,
    slot: GuardSlot,
    kind: string,
    create: BuiltinCreate,
    builtin: boolean,
    group: GroupCheck | undefined,
    data: unknown
  ) {
    if (mint !== MINT) {
      throw new TypeError('A guard spec is made by defineGuard()');
    }

    this.#slot = slot;
    this.#kind = kind;
    this.#create = create;
    this.#builtin = builtin;
    this.#group = group;
    this.#data = data;
  }

  // As on a handle: views for the holder, which the package never reads, so
  // the spec needs no freeze for a rewritten `kind` or `slot` to change nothing.
  get slot(): GuardSlot {
    return this.#slot;
  }

  get kind(): string {
    return this.#kind;
  }

  // The private reads are module functions assigned here rather than static
  // methods: a static method is public, and a spec's constructor is one
  // `Object.getPrototypeOf()` away from whoever holds the spec.
  static {
    isRecipe = (value): value is GuardRecipe =>
      typeof value === 'object' && value !== null && #create in value;
    specSlotOf = (spec) => spec.#slot;
    specKindOf = (spec) => spec.#kind;
    createOf = (spec) => spec.#create;
    builtinOf = (spec) => spec.#builtin;
    specGroupOf = (spec) => spec.#group;
    dataOf = (spec) => spec.#data;
  }
}

/**
 * A spec's kind as `defineGuard()` made it, which its holder cannot change.
 * Only for a spec already checked with `isGuardSpec()` or `requireSpecs()`.
 *
 * @internal
 */
export function specKind(spec: GuardSpec): string {
  return specKindOf(spec as unknown as GuardRecipe);
}

// Assigned by the class's static block: the only reads of its private fields.
let handleKindOf: (handle: GuardHandle) => string;
let attachHooks: (handle: GuardHandle, hooks: GuardHooks) => void;
let isHandle: (value: unknown) => value is GuardHandle;
let hooksOfHandle: (handle: GuardHandle) => GuardHooks;
let bitOf: (handle: GuardHandle) => number;
let isBuiltin: (handle: GuardHandle) => boolean;
let groupOf: (handle: GuardHandle) => GroupCheck | undefined;

/**
 * A handle. Its hooks sit in a private field that only this module reads, so
 * holding a handle still grants nothing. They are attached once, after
 * `create()` has been handed the handle and returned them.
 *
 * What the gate needs of a guard is a private field of its handle too, so a
 * value's guard list is its handles and nothing is built per value beside them.
 */
class GuardHandle {
  readonly #slot: GuardSlot;
  readonly #kind: string;
  #hooks: GuardHooks | undefined;
  readonly #bit: number;
  readonly #builtin: boolean;
  readonly #group: GroupCheck | undefined;

  constructor(
    mint: symbol,
    slot: GuardSlot,
    kind: string,
    builtin: boolean,
    group: GroupCheck | undefined
  ) {
    if (mint !== MINT) {
      throw new TypeError('A guard is created by the constructor of the value it guards');
    }

    this.#slot = slot;
    this.#kind = kind;
    this.#hooks = undefined;
    this.#bit = SLOT_BIT[slot];
    this.#builtin = builtin;
    this.#group = group;
  }

  // Read-only views for whoever holds the handle. Nothing in the package reads
  // these: it reads the private fields through `guardKind()` and the accessors
  // below, so a property defined over one of them on an instance changes what
  // its holder sees and nothing the gate or the wire decides. That is also why
  // the handle is not frozen, which cost more than the rest of making it.
  get slot(): GuardSlot {
    return this.#slot;
  }

  get kind(): string {
    return this.#kind;
  }

  // Module functions, not static methods, for the reason the spec's are: a
  // handle comes out of `guardsOf()`, and a static method on its class would
  // hand its holder the hooks, and with `attach` the means to replace them.
  static {
    handleKindOf = (handle) => handle.#kind;
    attachHooks = (handle, hooks) => {
      handle.#hooks = hooks;
    };
    isHandle = (value): value is GuardHandle =>
      typeof value === 'object' && value !== null && #hooks in value;
    hooksOfHandle = (handle) => handle.#hooks!;
    bitOf = (handle) => handle.#bit;
    isBuiltin = (handle) => handle.#builtin;
    groupOf = (handle) => handle.#group;
  }
}

/**
 * A guard's kind as it was created, which its holder cannot change.
 *
 * @internal
 */
export function guardKind(guard: Guard): string {
  return handleKindOf(handleOf(guard));
}

/** A handle as this module holds it; every `Guard` is one. */
function handleOf(guard: Guard): GuardHandle {
  return guard as unknown as GuardHandle;
}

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
  if (!(GUARD_SLOTS as readonly string[]).includes(slot)) {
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

  if (typeof create !== 'function') {
    throw new TypeError('defineGuard: create must be a function that returns the guard hooks');
  }

  return new GuardRecipe(
    MINT,
    slot,
    kind,
    create,
    false,
    undefined,
    undefined
  ) as unknown as GuardSpec;
}

/**
 * `defineGuard()` for the package's own guards: a reserved kind, and a guard
 * that runs ahead of every other in its slot, where the built-in check of the
 * slot ran before the check became a guard. `create` is handed `data` with the
 * value's handle and context, so a module defines it once and a spec per
 * option set carries only the options.
 *
 * @internal
 */
export function defineBuiltinGuard<D>(
  slot: GuardSlot,
  kind: string,
  create: (handle: Guard, context: BuiltinContext, data: D) => GuardHooks,
  group?: GroupCheck,
  data?: D
): GuardSpec {
  return new GuardRecipe(
    MINT,
    slot,
    kind,
    create as BuiltinCreate,
    true,
    group,
    data
  ) as unknown as GuardSpec;
}

/** Whether `value` is a spec `defineGuard()` made. */
export function isGuardSpec(value: unknown): value is GuardSpec {
  return isRecipe(value);
}

/**
 * A list's entries in a plain array, each read once, `length` read once.
 *
 * A loop rather than `slice()`, which builds its result through the list's
 * species constructor, so a subclass of `Array` could return an object whose
 * entries still change; and rather than `Array.from()`, which costs a ttl
 * construction about 100 ns.
 *
 * @internal
 */
export function copyList(list: readonly unknown[]): unknown[] {
  const length = list.length;
  const copy: unknown[] = new Array<unknown>(length);

  for (let index = 0; index < length; index++) {
    copy[index] = list[index];
  }

  return copy;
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

  // Copied once, and only the copy is checked and used: the construction reads
  // the list more than once (the revocation lead, each kind's shape(), the
  // guards themselves), and an array whose elements are getters, or a Proxy,
  // could show a spec to one read and another to the next. A revocation spec
  // shown only to the lead's check would leave the value with no revocation
  // guard, and a ttl spec shown only to a kind's first pass would escape the
  // policy's expiry rules.
  const copy = copyList(specs as readonly unknown[]);

  if (copy.length === 0) {
    return NO_GUARDS as unknown as readonly GuardSpec[];
  }

  for (const spec of copy) {
    if (!isGuardSpec(spec)) {
      throw new TypeError(
        isHandle(spec)
          ? 'SensitiveString: guards takes specs from defineGuard(), not a guard handle; ' +
              'a guard belongs to the value it was created for and its derivatives'
          : 'SensitiveString: every entry in guards must be a spec from defineGuard()'
      );
    }
  }

  return copy as readonly GuardSpec[];
}

/**
 * Create one value's guards from its specs, which the constructor has checked
 * with `requireSpecs()`: anything that is not a spec is refused there, a handle
 * included, because only derivation adopts a guard that already exists, and a
 * constructor that adopted a handle would let whoever held it share the guard's
 * budget with a value of their own making.
 */
export function createGuards(
  specs: readonly GuardSpec[],
  context: BuiltinContext,
  lead?: GuardSpec
): readonly Guard[] {
  if (specs.length === 0) {
    return lead === undefined ? NO_GUARDS : [createGuard(lead, context)];
  }

  // The package's guard of the first slot, which every value of a class with
  // its kind gets: placed first, which is where sorting would put it, so a
  // list that was in order stays in order. Its place is held from the start
  // because `unshift()` costs more than the rest of building the list.
  const guards: Guard[] = lead === undefined ? [] : [undefined as unknown as Guard];

  for (const spec of specs) {
    guards.push(createGuard(spec, context));
  }

  if (lead !== undefined) {
    guards[0] = createGuard(lead, context);
  }

  // In gate order already, so a value built from one state adopts this list
  // as it is. Not frozen: the list never leaves the class, which hands out
  // copies (`guardsOf()`, and each kind's group in `encodeGuards()`).
  return sortGuards(guards);
}

function createGuard(spec: GuardSpec, context: BuiltinContext): Guard {
  const recipe = spec as unknown as GuardRecipe;
  const create = createOf(recipe);
  const builtin = builtinOf(recipe);
  const kind = specKindOf(recipe);
  const handle = new GuardHandle(MINT, specSlotOf(recipe), kind, builtin, specGroupOf(recipe));

  // Only the package's own are told about the value: a caller's guard gets
  // its handle, and never the policy object, which it could change.
  const made = builtin
    ? create(handle as unknown as Guard, context, dataOf(recipe))
    : (create as unknown as (handle: Guard) => GuardHooks)(handle as unknown as Guard);

  // The package's own hooks are taken as they are: each is a fresh object
  // nothing outside the package holds, so there is nobody to swap a hook,
  // and the copy would be paid on every construction.
  attachHooks(handle, builtin ? made : requireHooks(made, kind));
  return handle as unknown as Guard;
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
/**
 * Sort guards into gate order, in place: by slot, and within a slot the
 * package's own first, then in the order they were adopted. Stable, so that
 * last order holds; the package's own run first across every state because
 * the built-in check of a slot ran ahead of its guards before it became one.
 * The slot bits rise in gate order, so they order the slots as well.
 */
function sortGuards(guards: Guard[]): Guard[] {
  // Most lists arrive in order, the built-in specs being made in gate order,
  // and checking that is cheaper than a sort.
  for (let index = 1; index < guards.length; index++) {
    if (compareGuards(guards[index - 1]!, guards[index]!) > 0) {
      return guards.sort(compareGuards);
    }
  }

  return guards;
}

function compareGuards(a: Guard, b: Guard): number {
  const left = handleOf(a);
  const right = handleOf(b);

  return bitOf(left) - bitOf(right) || Number(!isBuiltin(left)) - Number(!isBuiltin(right));
}

/**
 * The guards of a value, in the order the gate runs them, from the guards of
 * each of its states. Computed once, when a value adopts its states; a value of
 * one state takes that state's list, which is already in order.
 *
 * No deduplication here: a guard belongs to the one state it was created for,
 * and a derivative already holds each state once.
 *
 * Takes the states and reads each one's list, and copies by index: a list per
 * state mapped out first and spread into `push()` cost a `concat()` of two
 * values about 30 ns.
 */
export function orderGuards(
  states: readonly { readonly guards: readonly Guard[] }[]
): readonly Guard[] {
  if (states.length === 1) {
    return states[0]!.guards;
  }

  const all: Guard[] = [];

  for (let at = 0; at < states.length; at++) {
    const group = states[at]!.guards;

    for (let index = 0; index < group.length; index++) {
      all.push(group[index]!);
    }
  }

  return all.length === 0 ? NO_GUARDS : sortGuards(all);
}

/**
 * The runs of a value's grouped built-in kinds, at the index of the first guard
 * of each, or `undefined` when no grouped kind has two guards in the value,
 * which is nearly every value: `checkGuards()` then hands each grouped guard's
 * hooks to its kind's check alone.
 */
export function runsOf(guards: readonly Guard[]): readonly (GroupRun | undefined)[] | undefined {
  if (!repeatsGroupedKind(guards)) {
    return undefined;
  }

  let runs: (GroupRun | undefined)[] | undefined;
  // The kinds met so far and their runs, side by side; a value has a handful
  // of guards, so lists are enough, and most values never make them.
  let kinds: string[] | undefined;
  let found: { readonly group: GroupCheck; readonly hooks: GuardHooks[] }[] | undefined;

  for (let index = 0; index < guards.length; index++) {
    const handle = handleOf(guards[index]!);
    const group = groupOf(handle);

    if (group === undefined) {
      continue;
    }

    const kind = handleKindOf(handle);
    kinds ??= [];
    found ??= [];
    let at = kinds.indexOf(kind);

    if (at < 0) {
      at = kinds.push(kind) - 1;
      found.push({ group, hooks: [] });
      runs ??= new Array<GroupRun | undefined>(guards.length).fill(undefined);
      runs[index] = found[at];
    }

    found[at]!.hooks.push(hooksOfHandle(handle));
  }

  return runs;
}

/**
 * Whether two of these guards are of one grouped kind. A value has a handful
 * of guards, so a nested walk is cheaper than building anything to answer it.
 */
function repeatsGroupedKind(guards: readonly Guard[]): boolean {
  for (let index = 0; index < guards.length; index++) {
    const handle = handleOf(guards[index]!);

    if (groupOf(handle) === undefined) {
      continue;
    }

    const kind = handleKindOf(handle);

    for (let other = index + 1; other < guards.length; other++) {
      const next = handleOf(guards[other]!);

      if (groupOf(next) !== undefined && handleKindOf(next) === kind) {
        return true;
      }
    }
  }

  return false;
}

/**
 * The slots a value has guards in, and whether any has a commit, as bits. The
 * gate reads the commit bit, so a value whose guards commit nothing skips both
 * commit walks.
 */
export function slotsOf(guards: readonly Guard[]): number {
  let slots = 0;

  for (const guard of guards) {
    const handle = handleOf(guard);
    slots |= bitOf(handle);

    if (hooksOfHandle(handle).commit !== undefined) {
      slots |= HAS_COMMIT;
    }
  }

  return slots;
}

/**
 * Run every guard's check, in gate order. A value's list is sorted by slot,
 * and within a slot the package's guards first, when the value adopts it, so
 * one walk runs the slots in order: since every built-in check became a guard
 * nothing runs between two slots, and a walk per slot would only repeat this
 * one. A guard of a grouped kind is checked through its value's run, once, at
 * the first of them; the rest are answered by that. With no run, every grouped
 * guard is alone in its kind and is checked by itself.
 */
export function checkGuards(
  guards: readonly Guard[],
  runs: readonly (GroupRun | undefined)[] | undefined,
  access: GuardAccess,
  ctx: RevealContext | undefined,
  label: string | undefined
): void {
  for (let index = 0; index < guards.length; index++) {
    const handle = handleOf(guards[index]!);
    const group = groupOf(handle);

    if (group === undefined) {
      hooksOfHandle(handle).check(access, ctx, label);
    } else if (runs === undefined) {
      // The only guard of its kind in the value.
      group(hooksOfHandle(handle), access, ctx, label);
    } else {
      const run = runs[index];
      run?.group(run.hooks, access, ctx, label);
    }
  }
}

/** Which slots' commits a call runs, as bits: the class counts reveals between the two. */
export const BEFORE_BUDGET = 127 & ~SLOT_BIT.budget;
export const BUDGET_ONLY = SLOT_BIT.budget;

/** Run the commits of the guards in the slots `phase` selects, in gate order. */
export function commitGuards(guards: readonly Guard[], access: GuardAccess, phase: number): void {
  for (const guard of guards) {
    const handle = handleOf(guard);

    if (bitOf(handle) & phase) {
      hooksOfHandle(handle).commit?.(access);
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
  return isHandle(guard) && isBuiltin(guard) ? hooksOfHandle(guard) : undefined;
}

/**
 * The hooks of the package's guards of `kind` among a value's, in their order,
 * or only of the ones also in `among`: what a kind's module reads a value's
 * state from. A fresh array, so the caller holds no list of the value's.
 *
 * @internal
 */
export function builtinHooksOfKind(
  guards: readonly Guard[],
  kind: string,
  among?: readonly Guard[]
): GuardHooks[] {
  const found: GuardHooks[] = [];

  for (let index = 0; index < guards.length; index++) {
    const guard = guards[index]!;
    const handle = handleOf(guard);

    // Only the package's guards can be of a reserved kind; `defineGuard()`
    // refuses one.
    if (
      handleKindOf(handle) === kind &&
      isBuiltin(handle) &&
      (among === undefined || among.includes(guard))
    ) {
      found.push(hooksOfHandle(handle));
    }
  }

  return found;
}

/** The hooks of one guard, for `renewGuard()`. */
export function hooksFor(guard: Guard): GuardHooks | undefined {
  return isHandle(guard) ? hooksOfHandle(guard) : undefined;
}

/**
 * What an inspection writes after a value's rendering for one of the package's
 * kinds, given the hooks of one guard of that kind: ` EXPIRED` for a deadline
 * that has passed, `undefined` for a guard with nothing to report. Registered
 * by the kind's own module when it loads, so the class reports a state without
 * importing the module that keeps it.
 */
type InspectMarker = (hooks: GuardHooks) => string | undefined;

const inspectMarkers = new Map<string, InspectMarker>();

/**
 * Register the inspection marker of one of the package's own kinds. Once per
 * kind: a second registration would let a module loaded later change what a
 * log line says about a value.
 *
 * @internal
 */
export function defineInspectMarker(kind: string, marker: InspectMarker): void {
  if (!BUILTIN_GUARD_KINDS.has(kind) || inspectMarkers.has(kind)) {
    throw new TypeError(`defineInspectMarker: '${kind}' has a marker or is not a package kind`);
  }

  inspectMarkers.set(kind, marker);
}

/**
 * The markers of a value's guards, each once, in the order of its guards, which
 * is the order the gate would refuse in: ` REVOKED EXPIRED EXHAUSTED`. Only the
 * package's guards report, and each marker observes without deciding: it calls
 * nothing outside the process and latches nothing, because a log line must not
 * make a network call and a value that was only printed has not been used.
 *
 * @internal
 */
export function markersOf(guards: readonly Guard[]): string {
  let markers = '';

  for (const guard of guards) {
    const handle = handleOf(guard);

    if (!isBuiltin(handle)) {
      continue;
    }

    const marker = inspectMarkers.get(handleKindOf(handle))?.(hooksOfHandle(handle));

    if (marker !== undefined && !markers.includes(marker)) {
      markers += marker;
    }
  }

  return markers;
}
