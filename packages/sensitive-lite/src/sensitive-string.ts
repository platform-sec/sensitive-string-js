import type {
  SensitivityClass,
  SensitivityPolicy,
  ClassOptions,
  SensitiveStringOptions,
  SerializedSensitiveString,
  RevealContext,
  RevealDetails,
} from './types.js';
import { constantTimeEquals, constantTimeEqualsBytes } from './compare.js';
import { bindPolicies } from './class-policies.js';
import { isInsideRedaction, RevealDuringRedactionError } from './redaction-scope.js';
import { PLAIN, SEAL_REQUIRED, type SealedBox, type StorageHooks } from './storage.js';
import {
  ClearedSensitiveValueError,
  RenewalNotAllowedError,
  SensitiveBsonError,
} from './errors.js';
import { registerLibraryFile } from './library-files.js';
import { NO_OBSERVERS, type CompiledObservers } from './observer.js';
import {
  NO_KINDS,
  decodeGuards,
  encodeGuards,
  leadOf,
  shapingKinds,
  shapeSpecs,
  type BoundPolicy,
  type CompiledKind,
  type GuardWireTarget,
} from './guard-kind.js';
import {
  BEFORE_BUDGET,
  BUDGET_ONLY,
  NO_GUARDS,
  builtinHooksOfKind,
  checkGuards,
  HAS_COMMIT,
  slotsOf,
  commitGuards,
  createGuards,
  requireSpecs,
  hooksFor,
  orderGuards,
  type Guard,
  type GuardSpec,
  type GuardEntry,
  guardKind,
  markersOf,
  runsOf,
  specKind,
  type GroupRun,
  type GuardHooks,
} from './guard.js';
import type { RedactionSurface } from './redaction-observer.js';
import type { RevocationLists } from './revocation-lists.js';
import { claimCopy, COPY_KEY, foreignCopyOf, ForeignCopyError } from './copy-brand.js';
import { ownedField, ownOptions } from './own-property.js';

// The constructor and the gate sit between an observer that captures a stack
// and the caller, so development mode drops this file's frames.
registerLibraryFile();

/**
 * This evaluation's copy brand, claimed at load: a copy of the package of
 * another version throws here, before its class exists (`copy-brand.ts`).
 */
const COPY = claimCopy();

/**
 * Node.js custom inspect symbol for util.inspect() and console.log().
 */
const NODE_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');

/**
 * The longest label a value may carry. A revocation pattern is tested against
 * every label a value carries on each read, and a label can arrive from the
 * wire, so its length bounds what a pattern's backtracking can cost; with the
 * two unbounded quantifiers a pattern may hold (`revocation-lists.ts`), about
 * 20 ms at this length. An audit label is a name, and 256 characters leaves a
 * dotted path room.
 */
export const MAX_LABEL_LENGTH = 256;

/**
 * Refuse a label longer than {@link MAX_LABEL_LENGTH}, naming `where`.
 *
 * An operation that composes its result's label from its sources' (`concat`,
 * `hash`, `hmac`, `matchGroups`, a template's `label`) calls this before it
 * reads them, so the refusal neither audits nor charges a read it then
 * discards. The constructor would refuse the label anyway, after the read.
 *
 * @internal
 */
export function refuseLongLabel(label: string | undefined, where: string): void {
  if (label !== undefined && label.length > MAX_LABEL_LENGTH) {
    throw new RangeError(
      `${where}: a label is at most ${MAX_LABEL_LENGTH} characters, and this one would have ` +
        `${label.length}`
    );
  }
}

/**
 * Name the kind of value the constructor refused, and nothing of its content:
 * the message may be logged, and an object or array can hold the secret that
 * was meant to be protected.
 */
function describeNonString(value: unknown): string {
  if (value === null || value === undefined) {
    return String(value);
  }

  if (value instanceof Sensitive) {
    return 'a SensitiveString';
  }

  if (value instanceof Uint8Array) {
    return Buffer.isBuffer(value) ? 'a Buffer' : 'a byte array';
  }

  if (Array.isArray(value)) {
    return 'an array';
  }

  const type = typeof value;
  return type === 'object' ? 'an object' : `a ${type}`;
}

/**
 * The audit record every operation but `mask()` reports. Shared and frozen: it
 * is handed to caller-supplied audit hooks.
 */
const REVEAL_AUDIT_DETAILS: RevealDetails = Object.freeze({ operation: 'reveal' as const });

/**
 * Two inputs a policy's `redact` is asked about, to learn whether its output
 * depends on what it is given.
 *
 * Obvious non-secrets, and never anything a caller supplied: they exist to be
 * discarded. `registerPolicy` already runs a caller's redactor over canaries of
 * its own at registration, so probing one is not a new kind of thing to do.
 */
const REDACTION_PROBE_A = 'sensitive-string-probe-a';
const REDACTION_PROBE_B = 'sensitive-string-probe-b';

/**
 * Whether a policy's rendering depends on the value it is handed.
 *
 * The default policies and almost every custom one emit a constant marker and
 * ignore the argument. Deterministic redaction does not: its whole purpose is a
 * tag derived from the value, so two values must render differently.
 *
 * Only `fromBuffer` asks, and only because the answer decides whether it has to
 * decode the plaintext to render it. A redactor that answers `true` for an
 * unrelated reason, one that is random rather than value-derived, costs that
 * decode and nothing else.
 */
function redactionReadsValue(policy: SensitivityPolicy): boolean {
  try {
    return policy.redact(REDACTION_PROBE_A) !== policy.redact(REDACTION_PROBE_B);
  } catch {
    // A broken redactor renders as the class marker anyway, through the
    // fallback in `#keepSealed`. Nothing here needs the plaintext.
    return false;
  }
}

/**
 * How a caller uses the raw value determines authorization and auditing.
 * Safe reads only feed redaction or intentionally public metadata. Comparisons
 * are authorized but are not reveals. Exposing reads are authorized and audited.
 */
/**
 * Refuse a policy hook's answer unless it is the one the gate can act on.
 *
 * `checkRevealAllowed` denies by throwing, so its only meaningful return is
 * `undefined`. TypeScript accepts an `async` function where a `void`-returning
 * one is expected, and an `async` hook that throws after its first `await`
 * throws into a Promise nobody reads, after the gate has already handed the
 * raw value back: the hook fails open, silently, on exactly the reads it was
 * written to refuse. The declared type is `undefined`, which rejects the
 * `async` form at compile time; this is the same rule at runtime, for a hook
 * written in JavaScript or cast past the type. A Promise cannot deny a read
 * that has already returned, so returning one is treated as a denial, and so
 * is any other value: a hook that returns `false` meant to deny.
 */
function refuseHookReturn(returned: unknown, klass: SensitivityClass): void {
  if (returned === undefined) {
    return;
  }

  const why = isThenable(returned)
    ? 'a Promise. The hook must be synchronous: a Promise cannot deny a read that has already returned'
    : `${returned === null ? 'null' : `a ${typeof returned}`}. The hook denies by throwing and must return undefined`;

  throw new TypeError(`checkRevealAllowed for sensitivity class '${klass}' returned ${why}`);
}

function isThenable(value: unknown): boolean {
  return (
    (typeof value === 'object' || typeof value === 'function') &&
    value !== null &&
    typeof (value as { then?: unknown }).then === 'function'
  );
}

type RawValueAccess = 'safe' | 'compare' | 'expose';

/**
 * Shared by a value and all of its derivatives. Feature implementations add
 * constraint state (such as reveal counters) here rather than copying it.
 */
interface SensitiveStringState {
  readonly options: SensitiveStringOptions;
  /**
   * Exposures charged against this value. Monotonic, counted whether or not
   * the value limits them, so `revealCount` answers for every value.
   */
  reveals: number;
  /**
   * When the value this state belongs to was destroyed, epoch milliseconds, or
   * `undefined` while it still exists.
   *
   * Mutable and shared, like a guard's state: an owner's `clear()` writes
   * it and every value derived from that owner reads it, which is how a clear
   * refuses a substring the caller cleared nothing on. A derivative never
   * writes it, because the state object it would write is the one its sources
   * are still using.
   */
  clearedAt: number | undefined;
  /**
   * The guards created for the value this state belongs to, from the specs its
   * constructor was given. Shared with every derivative, like everything else
   * here, so a budget a guard keeps is spent for the source through a substring.
   */
  readonly guards: readonly Guard[];
}

/** The same, for a derivative between construction and adopting its sources. */
const NO_STATES: readonly SensitiveStringState[] = Object.freeze([]);

/**
 * How many states a derivation collects by searching its list before it makes
 * a `Set` of them (`#distinctStates`).
 */
const SEARCHED_STATES = 8;

/**
 * Passed in place of options by `#derived`, which supplies the state of the
 * values the derivative came from instead of planning its own.
 *
 * Without it a derived value would be planned as a fresh one, and a class whose
 * policy sets `requireExpiration` would refuse to produce a substring of a value
 * that does have a deadline. The symbol is module-private and unreachable from
 * a caller, so the only way onto this path is from inside the class.
 */
const DERIVED_CONSTRUCTION = Symbol('SensitiveString.derived');

/**
 * Where a class's values take their policies from. A value takes its class's
 * binding once, at construction, from `new.target`, and keeps it.
 */
export interface PolicySource extends CompiledObservers {
  policyFor(klass: SensitivityClass): SensitivityPolicy;
  hasPolicy(klass: SensitivityClass): boolean;
  /** The classes a value may have, for an error that lists them. */
  classes(): SensitivityClass[];
  /**
   * The guard kinds a value of the class is shaped by, and that its wire is
   * exactly as wide as.
   */
  readonly kinds: ReadonlyMap<string, CompiledKind>;
  /**
   * Whether `deserialize()` refuses a field neither the class nor a kind owns.
   * True for every class the package binds: a field nobody reads is a
   * constraint the receiver would drop without a word.
   */
  readonly refuseUnknownFields: boolean;
  /**
   * How the class seals a value, or `undefined` for a class that stores every
   * value as a string (`storage.ts`).
   */
  readonly storage: StorageHooks | undefined;
  /**
   * The guards `SensitiveString`'s options stand for (`option-guards.ts`), or
   * `undefined` for a class that takes guards through `guards` alone and
   * refuses those options rather than drop the constraints they ask for.
   */
  readonly fromOptions: ((options: SensitiveStringOptions) => OptionGuards) | undefined;
  /**
   * The label and pattern lists a revocation guard of the class's values
   * searches (`revocation-lists.ts`), or `undefined` for a class given none:
   * `SensitiveString` has the process-global lists, a class from
   * `createSensitive()` only the lists it was given as `revocations`.
   */
  readonly revocations: RevocationLists | undefined;
}

/** What `fromOptions` makes of one value's options. */
export interface OptionGuards {
  /** The specs, in the order the options are checked in. */
  readonly specs: readonly GuardSpec[];
  /** A revocation guard bound to the value's registry, which replaces the class's own. */
  readonly registered: GuardSpec | undefined;
}

/**
 * A binding as a bound class keeps it: with the spec of the guard every value
 * of the class gets first, worked out once from its kinds.
 */
interface ClassBinding extends PolicySource {
  readonly lead: GuardSpec | undefined;
  /** The lead's kind, read once so a construction compares strings. */
  readonly leadKind: string | undefined;
  /** The kinds whose `shape()` a construction asks, from `shapingKinds()`. */
  readonly shaping: readonly CompiledKind[];
}

/**
 * The options that only `SensitiveString` reads, and the guard that does the
 * same for any other class. Every other class refuses them: a value built with
 * `{ ttl }` under a class that read no `ttl` would never expire.
 */
const FACADE_OPTIONS: ReadonlyMap<string, string> = new Map([
  ['ttl', 'ttlGuard()'],
  ['expiresAt', 'ttlGuard()'],
  ['allowRenewal', 'ttlGuard()'],
  ['maxRenewals', 'ttlGuard()'],
  ['onExpire', 'ttlGuard()'],
  ['maxReveals', 'budgetGuard()'],
  ['revealWindow', 'budgetGuard()'],
  ['maxRevealsPerWindow', 'budgetGuard()'],
  ['revocationRegistry', 'revocationGuard()'],
  ['restrictions', 'environmentGuard()'],
  ['destinations', 'destinationGuard()'],
  ['releasedBy', 'releaseGuard()'],
]);

/** A class the package may build values with. */
export type BoundClass = abstract new (...args: never[]) => Sensitive<SensitivityClass>;

interface Bound {
  readonly cls: BoundClass;
  readonly binding: ClassBinding;
}

const bindings = new WeakMap<object, Bound>();

/**
 * The base class's own binding: the built-in policies, frozen, with no kinds,
 * no observers, no storage and none of `SensitiveString`'s options. A value of
 * the base class reads no registry and no process-global switch, and a guarded
 * one crosses no wire, because no kind would read its guards on the far side.
 */
const BASE_POLICIES: PolicySource = bindPolicies({}, NO_KINDS, NO_OBSERVERS, undefined);

/**
 * Bind a class: every value constructed with it as `new.target`, or with a
 * subclass of it that is not bound itself, reads `binding`, and the package
 * builds that value's derivatives and rebuilt copies with `cls` rather than with
 * whatever subclass the caller used.
 *
 * Once per class: a binding that could be replaced would let a later import
 * change which policies existing code builds values under.
 */
export function bindClass(cls: BoundClass, binding: PolicySource): void {
  if (typeof cls !== 'function' || !(cls.prototype instanceof Sensitive)) {
    throw new TypeError('bindClass: only a subclass of Sensitive can be bound');
  }

  if (bindings.has(cls)) {
    throw new TypeError(`bindClass: ${cls.name || 'the class'} is already bound`);
  }

  bindings.set(cls, Object.freeze({ cls, binding: classBinding(binding) }));
}

function classBinding(binding: PolicySource): ClassBinding {
  const lead = leadOf(binding.kinds);

  return Object.freeze({
    ...binding,
    lead,
    leadKind: lead === undefined ? undefined : specKind(lead),
    shaping: shapingKinds(binding.kinds),
  });
}

/**
 * The class `resolveBinding()` last found bound itself, with its binding.
 *
 * A program builds nearly all of its values under one class, and the map
 * lookup was about 5% of a `substring()`. Only a class that is bound itself is
 * remembered: `bindClass()` binds a class once and nothing unbinds one, so its
 * answer never changes. A subclass that is not bound takes the answer of the
 * nearest bound class above it, which is a fact about its prototype chain as
 * it stands at the call, so it is walked every time. Holds one class and its
 * binding alive, where the map holds none.
 */
// Starts as an object nothing else holds, so a call with no class, which a
// detached static method can make, misses the cache and fails in the walk
// below as it did before the cache.
let lastBoundClass: object = {};
let lastBound: Bound | undefined;

/** The nearest bound class at or above `target`, and its binding. */
export function resolveBinding(target: object): Bound {
  if (target === lastBoundClass) {
    return lastBound!;
  }

  for (
    let current: object | null = target;
    current !== null;
    current = Object.getPrototypeOf(current) as object | null
  ) {
    const bound = bindings.get(current);

    if (bound !== undefined) {
      if (current === target) {
        lastBoundClass = target;
        lastBound = bound;
      }

      return bound;
    }
  }

  throw new TypeError('Sensitive: constructed through a class that does not extend Sensitive');
}

/**
 * Package-internal derivation of a value from one or more existing values.
 *
 * An operation that builds on protected values must retain the state of every
 * value it read, so a constraint such as a reveal counter is never dropped by
 * deriving from it. That logic lives in the private `SensitiveString.#derived`,
 * which is only reachable from inside the class body, so the class publishes it
 * here for the sibling modules that build derived values.
 *
 * This binding is deliberately absent from `index.ts`, and the package `exports`
 * map declares no deep entry, so it is not part of the published API.
 *
 * @internal
 */
export type DeriveSensitiveString = <D extends SensitivityClass>(
  value: string,
  klass: D,
  label: string | undefined,
  sources: readonly Sensitive<SensitivityClass>[]
) => Sensitive<D>;

/**
 * Assigned once, from the static block at the end of the class body.
 *
 * @internal
 */
export let deriveSensitiveString: DeriveSensitiveString;

/**
 * Refuse sources bound by different factories, or bound otherwise than
 * `binding` when one is given. Run before any source is read, so a refused
 * derivation neither audits nor charges a read it never makes.
 *
 * Assigned once, from the static block at the end of the class body.
 *
 * @internal
 */
export let requireOneBinding: (
  sources: readonly Sensitive<SensitivityClass>[],
  binding?: PolicySource
) => void;

/**
 * Package-internal serialization under a caller-described audit record.
 *
 * `serialize()` reads through the gate with the fixed `reveal` record, so a
 * sibling module that puts a value on the wire for a reason of its own, as
 * `toWorkerPayload()` does, could not say so in the audit log. This is the
 * same read with the details supplied, published the way `deriveSensitiveString`
 * is: absent from `index.ts` and unreachable through the package `exports` map.
 *
 * @internal
 */
export type SerializeSensitiveString = (
  value: Sensitive<SensitivityClass>,
  ctx: RevealContext | undefined,
  details: RevealDetails
) => SerializedSensitiveString;

/**
 * Assigned once, from the static block at the end of the class body.
 *
 * @internal
 */
export let serializeSensitiveString: SerializeSensitiveString;

/**
 * Package-internal question: whether every kind of this value's guards lets it
 * cross to another isolate. Throws the kinds' `UnserializableGuardError` when
 * one refuses, and returns for a value that can cross.
 *
 * Reads nothing through the gate, so asking is not a reveal and is not
 * charged, audited, or refused by anything the gate enforces.
 *
 * @internal
 */
export type CheckHandoff = (value: Sensitive<SensitivityClass>) => void;

/**
 * Assigned once, from the static block at the end of the class body.
 *
 * @internal
 */
export let checkHandoff: CheckHandoff;

/**
 * Package-internal rendering for the structure walkers.
 *
 * A walker that replaced a value with `String(value)` would report the
 * rendering to an observer as a coercion, and a coercion is the one surface an
 * observer cannot read as a prevented leak. This renders through the class's
 * own path under the `'structure'` surface, and answers `undefined` where the
 * receiver refuses: a Proxy around an instance answers `instanceof` through
 * the prototype it forwards and then fails the brand check. It also means an
 * own or subclass `toString` no longer decides what a walker writes. Published
 * the way `deriveSensitiveString` is, absent from `index.ts` and unreachable
 * through the package `exports` map.
 *
 * @internal
 */
export type RenderStructureRedaction = (value: object) => string | undefined;

/**
 * Assigned once, from the static block at the end of the class body.
 *
 * @internal
 */
export let renderStructureRedaction: RenderStructureRedaction;

/**
 * Renew through one of a value's own guards. Exported from `index.ts` as
 * `renewGuard`; assigned from the class's static block, like the bindings above.
 */
export let renewGuard: (
  value: Sensitive<SensitivityClass>,
  guard: Guard,
  request: unknown,
  ctx: RevealContext | undefined
) => void;

/**
 * Renew through the guard of `kind` the value owns, in `renew()`'s order:
 * refuse a cleared value, then a derivative, then run every guard's `'renew'`
 * check, then throw `missing(label)` when the value owns no guard of the kind,
 * then the guard's plan, the policy, the audit hook and the renewal. Assigned
 * from the class's static block.
 *
 * @internal
 */
export let renewOwned: (
  value: Sensitive<SensitivityClass>,
  kind: string,
  request: unknown,
  ctx: RevealContext | undefined,
  missing: (label: string | undefined) => Error
) => void;

/** A value's guards, in gate order, each marked with whether the value owns it. */
export let guardsOf: (value: Sensitive<SensitivityClass>) => readonly GuardEntry[];

/**
 * Package-internal: the hooks of a value's guards of one of the package's
 * kinds, in gate order, or with `owned` only of the guards the value owns: what
 * `isExpired()`, `isRevoked`, `revealsRemaining` and the other state members
 * read. `guardsOf()` answers the same for a caller, as a frozen list of frozen
 * entries made per call, and reading a state through it cost 200 to 800 ns
 * where 0.6.1 read a field. Refuses a value of another copy as `guardsOf()`
 * does, and hands out the hooks a kind's module could already reach through
 * `builtinHooksFor()`, never the value's own list.
 *
 * @internal
 */
export let builtinHooksOf: (
  value: Sensitive<SensitivityClass>,
  kind: string,
  owned: boolean
) => GuardHooks[];

/** A frozen copy of the policy a value is read under. */
export let policyOf: (value: Sensitive<SensitivityClass>) => Readonly<SensitivityPolicy>;

/**
 * Package-internal read of the raw value for disclosure, through the whole gate
 * and under the audit record given: the read `reveal()` makes, for the operation
 * modules (`strings.ts`, `regex.ts`, `hashing.ts`, `masking.ts`), which are
 * functions of a value rather than members of the class. Published the way
 * `deriveSensitiveString` is, absent from `index.ts` and unreachable through the
 * package `exports` map.
 *
 * @internal
 */
export let readExposed: (
  value: Sensitive<SensitivityClass>,
  ctx: RevealContext | undefined,
  details?: RevealDetails
) => string;

/**
 * Package-internal: the same read as {@link readExposed}, as UTF-8 bytes the
 * caller zeroes. For an operation that consumes bytes (`hash()`, `hmac()`): a
 * sealed value then decrypts into the buffer and never becomes a string, so the
 * read leaves no plaintext copy and costs the same whatever characters the
 * value holds, where a string read decodes and the digest encodes again, both
 * slower for non-ASCII text.
 *
 * @internal
 */
export let readExposedBytes: (
  value: Sensitive<SensitivityClass>,
  ctx: RevealContext | undefined,
  details?: RevealDetails
) => Buffer;

/**
 * Package-internal: the live policy a value is read under, for the operation
 * modules' own checks (`allowPartialQueries`, `allowMask`, `advisory.allowHash`,
 * `combineClasses`, `redact`). Not a copy, unlike `policyOf()`, because these
 * checks run on every call and read the registry's policy as the gate does.
 *
 * @internal
 */
export let livePolicyOf: (value: Sensitive<SensitivityClass>) => SensitivityPolicy;

/**
 * The policy a value's binding has for another class, or the constructor's
 * error for a class it has none for: how `reclassify()` refuses before reading.
 *
 * @internal
 */
export let classPolicyOf: (
  value: Sensitive<SensitivityClass>,
  klass: SensitivityClass
) => SensitivityPolicy;

/**
 * Whether a value holds a box rather than a string, for `isSealed()` in
 * `sealed-storage.ts`.
 *
 * @internal
 */
export let sealedOf: (value: Sensitive<SensitivityClass>) => boolean;

/**
 * `deserialize()` under a bound class, building the value sealed, for the
 * worker handoff (`worker.ts`), which rebuilds a value that was sealed on the
 * sending side sealed on this one. The caller checks first that the class has
 * a storage; a class without one refuses `{ sealed: true }` as its constructor
 * always does.
 *
 * @internal
 */
export let deserializeSealedUnder: (
  cls: BoundClass,
  serialized: unknown
) => Sensitive<SensitivityClass>;

/**
 * Refuse an option only `SensitiveString` reads, naming the guard that asks for
 * the same thing.
 *
 * Each name is read by property access, as the facade's reader reads it, so an
 * option is refused however the object holds it: own or inherited, enumerable
 * or not, a getter, or a Proxy that lists no keys. Enumerating the object
 * instead dropped all but the first two without a word, and a dropped option
 * is a dropped constraint. An option set to `undefined` is absent, as it is to
 * the facade.
 */
function refuseFacadeOptions(options: SensitiveStringOptions): void {
  for (const [name, guard] of FACADE_OPTIONS) {
    if ((options as Record<string, unknown>)[name] !== undefined) {
      throw new TypeError(
        `Sensitive: the '${name}' option is SensitiveString's, and this class does not read ` +
          `it; give the value guards: [${guard}] instead`
      );
    }
  }
}

/** The options every class reads itself. */
const CLASS_OPTIONS: ReadonlySet<string> = new Set(['sealed', 'guards']);

/** How much of an unknown option's name a refusal quotes. */
const MAX_OPTION_NAME = 64;

/**
 * Refuse an option no class reads, naming it.
 *
 * A misspelled `ttl` or `destinations` from untyped code, or a spread that
 * carried a field from elsewhere, was ignored, and an ignored option is a
 * constraint the caller believes the value has. TypeScript rejects an unknown
 * key only in an object literal written in place.
 *
 * Every string key below `Object.prototype` is checked, enumerable or not and
 * inherited or own, which is the set `ownOptions()` takes as the caller's and
 * the set the option readers see: an `Object.create(defaults)` with a known key
 * is read, so one with a misspelled key is refused. `constructor` is skipped,
 * as `ownOptions()` skips it, and a Proxy that lists no keys is not checked. An
 * option set to `undefined` is absent, as it is to every reader.
 * `SensitiveString`'s own options are known to every class, which refuses them
 * in `refuseFacadeOptions` with the guard to use instead.
 */
function refuseUnknownOptions(options: unknown, readsFacadeOptions: boolean): void {
  if (typeof options !== 'object' || options === null) {
    throw new TypeError(
      `Sensitive: options are an object or undefined; received ${describeNonString(options)}`
    );
  }

  for (
    let level: object | null = options;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    // String keys, non-enumerable ones included. Not `Reflect.ownKeys`, which
    // also lists symbols and cost a construction with options about 250 ns on
    // Node 22, against about 30 for this.
    for (const name of Object.getOwnPropertyNames(level)) {
      // A name `Object.prototype` has is skipped as well as `constructor`: an
      // object from another realm (a `vm` context, or `structuredClone` inside
      // Jest's sandbox) has that realm's `Object.prototype` below it, which the
      // walk does not stop at, and its `__defineGetter__` is not an option.
      // Asked last, since a known option answers first.
      if (
        CLASS_OPTIONS.has(name) ||
        FACADE_OPTIONS.has(name) ||
        Object.hasOwn(Object.prototype, name)
      ) {
        continue;
      }

      if (Reflect.get(options, name) === undefined) {
        continue;
      }

      const shown = name.length > MAX_OPTION_NAME ? `${name.slice(0, MAX_OPTION_NAME)}...` : name;
      const known = readsFacadeOptions
        ? [...CLASS_OPTIONS, ...FACADE_OPTIONS.keys()]
        : [...CLASS_OPTIONS];

      throw new TypeError(
        `Sensitive: ${JSON.stringify(shown)} is not an option this class reads; it reads ` +
          `${known.join(', ')}. An option nobody reads is a constraint the value would not have`
      );
    }
  }
}

/** Whether any of these specs is of `kind`. */
function hasSpecOfKind(specs: readonly GuardSpec[], kind: string): boolean {
  for (const spec of specs) {
    if (specKind(spec) === kind) {
      return true;
    }
  }

  return false;
}

/**
 * Secure wrapper for sensitive string data.
 *
 * Features:
 * - Runtime encapsulation via ES2022 #private fields.
 * - Automatic redaction in `toString()`, `toJSON()`, and `util.inspect()`.
 * - Constant-time comparison for credentials.
 * - Audit hooks on access via `reveal()`.
 *
 * @typeParam C - Sensitivity class ('sensitive' | 'credential').
 *
 * @example
 * ```ts
 * const apiKey = new SensitiveString(process.env.API_KEY!, 'credential', 'api_key');
 * console.log(apiKey); // SensitiveString<credential:api_key> { [REDACTED:credential] }
 *
 * // Explicit access with audit context
 * const raw = apiKey.reveal({ name: 'api-call', reason: 'authenticating' });
 * ```
 */
const NO_SPECS: readonly GuardSpec[] = Object.freeze([]);

/**
 * Refuse a value from another copy of the package, or from an earlier
 * evaluation of this one, with both named; return for anything else.
 *
 * Called where a value failed the brand check and would otherwise be taken
 * for a plain object, a string or a non-value. It does not decide what the
 * caller does with a plain object: it only keeps a foreign value from being
 * one.
 *
 * @throws ForeignCopyError If `value` carries another copy's brand.
 * @internal
 */
export function refuseForeignCopy(value: unknown, operation?: string): void {
  const theirs = foreignCopyOf(value, COPY);

  if (theirs !== undefined) {
    throw new ForeignCopyError(operation, theirs, COPY);
  }
}

/**
 * Whether `value` carries another copy's brand, for the walkers, which answer
 * rather than throw: a log line must not be what fails a request. Never throws.
 *
 * @internal
 */
export function isForeignCopy(value: unknown): boolean {
  return foreignCopyOf(value, COPY) !== undefined;
}

/**
 * Whether `value` is a sensitive value of this copy, of any bound class, as
 * `instanceof Sensitive` answers, with a value of another copy refused rather
 * than answered `false`.
 *
 * The check for code that treats a value which is not sensitive as plain data:
 * a bare `instanceof` sends another copy's value, or one from before a
 * `resetModules()`, down the plain-data path, where it is stored or sent as its
 * redaction marker with no error.
 *
 * @param operation - What to name in the refusal, such as the caller's function.
 * @throws ForeignCopyError If `value` carries another copy's brand.
 *
 * @example
 * ```ts
 * if (isSensitiveValue(value, 'buildHeaders')) {
 *   return value.reveal(ctx);
 * }
 * ```
 */
export function isSensitiveValue(
  value: unknown,
  operation: string
): value is Sensitive<SensitivityClass> {
  if (value instanceof Sensitive) {
    return true;
  }

  refuseForeignCopy(value, operation);
  return false;
}

export class Sensitive<C extends SensitivityClass = 'sensitive'> {
  /**
   * The raw value, when this instance is not sealed. Using ES2022 #private for
   * true runtime encapsulation: this field is inaccessible outside the class,
   * even via reflection or type coercion.
   *
   * `undefined` exactly when {@link Sensitive.#box} is set. The two are
   * never both present, and the one that is present is chosen once at
   * construction and never changes afterwards.
   */
  #value: string | undefined;

  /**
   * The value's ciphertext, when this instance is sealed, from the storage its
   * class was bound with (`storage.ts`). This class never sees the cipher.
   *
   * Everything that decrypts it goes through `#open()`, which is reachable only
   * from inside the gate. Its `length` answers the `'safe'` length read, which
   * needs no authorization: decrypting for it would put a plaintext string in
   * the heap for a question that is documented as not sensitive.
   */
  #box: SealedBox | undefined;

  /**
   * State inherited from the values this instance was derived from. Multiple
   * sources are retained for concat so future constraints and counters remain
   * shared without dropping either parent.
   */
  #states: readonly SensitiveStringState[] = NO_STATES;

  /**
   * This instance's own state, or undefined when it was derived from other
   * values. Only an owner may renew: a derivative shares its sources' state by
   * reference, so renewing through one would silently extend the lifetime of
   * the value it came from, and of every other derivative of it.
   */
  #own: SensitiveStringState | undefined;

  /**
   * Every guard of every state, in gate order, computed once when the value
   * adopts its states. Empty for the common value, which pays one length check
   * per slot group for the feature.
   */
  #guards: readonly Guard[] = NO_GUARDS;

  /** The runs of `#guards`' grouped kinds, from `runsOf()`; `undefined` for most values. */
  #runs: readonly (GroupRun | undefined)[] | undefined = undefined;

  /** The slots `#guards` has guards in, and whether any commits, from `slotsOf()`. */
  #slots = 0;

  /**
   * Where this value's policies come from, and the class the package builds its
   * derivatives with. Taken from `new.target` at construction and never
   * reassigned, so a later change to a prototype cannot move a value to another
   * binding.
   */
  readonly #binding: ClassBinding;
  readonly #boundClass: BoundClass;

  /**
   * This instance's own clear, epoch milliseconds, or `undefined`.
   *
   * Set on any instance, owner or derivative. The shared `clearedAt` beside it
   * says a value this one was built from was destroyed; this one says this
   * instance dropped its own copy of the plaintext, which is a separate fact
   * with a separate consequence: only the second releases anything.
   */
  #ownClearedAt: number | undefined;

  /**
   * The redacted rendering, taken by `clear()` from the live value immediately
   * before it is dropped, or `undefined` on a value that still has one.
   *
   * Retaining it discloses nothing the design had not already accepted: it is
   * the string the policy exists to emit in place of the value, so a copy of it
   * is what a log line would have held anyway.
   */
  #redaction: string | undefined;

  /**
   * The sensitivity classification for this value.
   */
  readonly klass: C;

  /**
   * Optional label for audit/compliance categorization.
   * Examples: 'api_key', 'email', 'ssn', 'session_token'
   */
  readonly label: string | undefined;

  /**
   * Create a new SensitiveString.
   *
   * @param value - The raw string value to protect
   * @param klass - The sensitivity classification ('credential' or 'sensitive')
   * @param label - Optional label for audit/compliance (e.g., 'api_key', 'email')
   * @param options - Shared options for access constraints and feature behavior
   * @throws Error If both `ttl` and `expiresAt` are given, if only one half of the rate limit is given, if a restriction set expresses no restriction, or if the class policy requires an expiration and neither is.
   * @throws TypeError If `value` is not a string, or an option has the wrong type.
   * @throws RangeError If `label` is longer than {@link MAX_LABEL_LENGTH} characters.
   * @throws RangeError If `ttl` is negative, `expiresAt` is an invalid Date, a reveal limit is out of range, or a restriction list is empty or holds a pattern that is neither a literal name nor a prefix.
   */
  constructor(value: string, klass: C, label?: string, options?: ClassOptions) {
    // Anything but a string would still redact, and then fail far from here:
    // a number breaks `equals()` inside Buffer.from, and an instance wrapped
    // again reveals the inner instance instead of its value. Refusing at
    // construction keeps a wrong value from surviving long enough to be trusted.
    if (typeof value !== 'string') {
      throw new TypeError(
        `SensitiveString expects a string value; received ${describeNonString(value)}`
      );
    }

    // A label that is not a string would reach every revocation pattern as
    // whatever its `toString()` returns, past the length bound below.
    if (label !== undefined && typeof label !== 'string') {
      throw new TypeError(`A label is a string or undefined; received ${describeNonString(label)}`);
    }

    if (label !== undefined && label.length > MAX_LABEL_LENGTH) {
      throw new RangeError(
        `A label is at most ${MAX_LABEL_LENGTH} characters; this one has ${label.length}`
      );
    }

    // `null` is no options, as 0.6.1 took it and as fromBuffer() still does.
    // Untyped code that writes `opts ?? null` reached the option readers here
    // and failed on a property read naming neither the constructor nor `null`.
    if ((options as unknown) === null) {
      options = undefined;
    }

    const bound = resolveBinding(new.target);

    // Before anything reads an option or an observer hears of the value, so a
    // misspelled key is what a caller is told about, and a refused value is
    // never tracked.
    if (options !== undefined && (options as unknown) !== DERIVED_CONSTRUCTION) {
      refuseUnknownOptions(options, bound.binding.fromOptions !== undefined);
    }

    this.#binding = bound.binding;
    this.#boundClass = bound.cls;

    this.#value = value;
    this.klass = klass;
    this.label = label;

    // The class's observers hear of every value, a derivative included, so this
    // is before the derived early return, and after the last write to a public
    // field, because the memory hygiene observer may freeze the value. Every
    // assignment below this point is to a `#private` field, which
    // `Object.freeze` does not touch. A class with no observer pays one
    // property read.
    const created = bound.binding.onCreate;

    if (created !== undefined) {
      created(this);
    }

    if ((options as unknown) === DERIVED_CONSTRUCTION) {
      // #derived assigns the sources' state objects immediately after this
      // returns. Planning state here would be discarded, and a policy that
      // requires an expiration would reject a derivative that has one.
      this.#own = undefined;
      return;
    }

    const guards = Sensitive.#createGuards(this.#binding, options, klass, label);
    const state: SensitiveStringState = {
      options: options ?? {},
      reveals: 0,
      clearedAt: undefined,
      guards,
    };

    this.#own = state;
    this.#adopt([state]);

    // Last in the constructor, so a value that fails to seal fails after every
    // other check has passed rather than in place of one. `#derived` does its
    // own sealing after the early return above, because a derivative takes its
    // storage from its sources rather than from the class's storage.
    const storage = this.#binding.storage;

    if (storage !== undefined) {
      const mode = storage.mode(ownedField(options, 'sealed') as boolean | undefined);

      if (mode !== PLAIN) {
        this.#seal(storage, value, mode === SEAL_REQUIRED);
      }
    } else if (ownedField(options, 'sealed')) {
      // A class that cannot seal refuses the request rather than holding the
      // string the caller asked it not to. Any truthy `sealed`, as the storage
      // reads it: `{ sealed: 1 }` from untyped code asks for a box too.
      throw new TypeError(
        'Sensitive: this class cannot seal a value; give createSensitive() ' +
          '{ storage: sealedStorage } to construct one with { sealed: true }'
      );
    }
  }

  /**
   * A new value's guards: the specs the class makes of `SensitiveString`'s
   * options, if it reads them, ahead of the caller's own, then each of the
   * class's kinds shaping its share, and last the guard every value of the
   * class gets, which a revocation guard among the specs takes the place of.
   */
  static #createGuards(
    binding: ClassBinding,
    options: SensitiveStringOptions | undefined,
    klass: SensitivityClass,
    label: string | undefined
  ): readonly Guard[] {
    let specs = NO_SPECS;
    let registered: GuardSpec | undefined;

    if (options !== undefined) {
      const { fromOptions } = binding;
      let made = NO_SPECS;

      if (fromOptions !== undefined) {
        ({ specs: made, registered } = fromOptions(options));
      } else {
        refuseFacadeOptions(options);
      }

      const given = requireSpecs(options.guards);
      specs = given.length === 0 ? made : made.length === 0 ? given : [...made, ...given];
    }

    const { shaping, lead } = binding;
    const policy = binding.policyFor(klass);

    // A value with a registry checks it whatever its class, as a value with an
    // expiry option expires whatever its class; the class's kinds decide only
    // what crosses the wire. A guard of the lead's kind among the specs, which a
    // payload marked revoked brings, latched, or a caller's `revocationGuard()`,
    // takes the lead's place.
    const first =
      registered !== undefined
        ? registered
        : lead !== undefined && !hasSpecOfKind(specs, binding.leadKind!)
          ? lead
          : undefined;

    return createGuards(
      shaping.length === 0 ? specs : shapeSpecs(shaping, specs, policy as BoundPolicy, klass),
      { klass, policy, label, revocations: binding.revocations },
      first
    );
  }

  /**
   * Move this instance's value from a string into a box, and drop the string.
   *
   * Called once, from the constructor or from `#derived`, and never again: an
   * instance is sealed or it is not, decided before any caller can observe it.
   *
   * `required` decides only what happens when sealing is unavailable. Each call
   * site works it out for itself, because the two have different reasons: the
   * constructor takes it from the storage's `mode`, which asks whether the
   * caller named `sealed: true` and whether `strict` is on, and `#derived`
   * always requires it, because a derivative
   * that fell back to a plaintext string is the R2 bypass the propagation
   * exists to close. `strict` is a preference about a caller's request; it has
   * no say over a rule.
   */
  #seal(storage: StorageHooks, value: string, required: boolean): void {
    // The storage falls back to `undefined` when the process cannot seal and
    // the seal is not required, and the value stays a string.
    const box = storage.sealString(value, this.klass, this.label, required);

    if (box !== undefined) {
      this.#keepSealed(box, value);
    }
  }

  /**
   * Hold a box the storage has sealed, capture the rendering, and drop the
   * string.
   *
   * `rendered` is what the class policy is asked to redact. It is the live
   * value on the constructor path. On the `fromBuffer` path there is no live
   * value, so it is the empty string when the policy's rendering does not
   * depend on its argument and the decoded plaintext when it does; `fromBuffer`
   * decides which, because only it knows what that decision costs.
   */
  #keepSealed(box: SealedBox, rendered: string): void {
    // The rendering is captured rather than computed later, and this is the one
    // place in the library where a rendering outlives the value it came from.
    // Deterministic redaction reads the raw value, so a policy that HMACs it
    // would otherwise force a decrypt on every log line, and computing the tag
    // after the value was sealed would be worse still.
    //
    // The seal has already happened, before anything is written here. Sealing
    // can refuse, and `#seal` may then fall back to leaving this a plaintext
    // value; an instance that took that path has to be indistinguishable from
    // one that never asked to be sealed, which it would not be if it were
    // already carrying a frozen rendering.
    //
    // A custom redact that throws must not undo the seal, for the reason
    // `clear()` gives for the same fallback: refusing to protect a secret
    // because its renderer is broken is the wrong way to fail.
    try {
      this.#redaction ??= this.#policy().redact(rendered);
    } catch {
      this.#redaction = `[REDACTED:${this.klass}]`;
    }

    this.#box = box;
    this.#value = undefined;
  }

  /**
   * Decrypt this instance's box into bytes the caller owns and may zero.
   *
   * Private, and called only from the two gated readers, which is what
   * `INV-SEAL-003` rests on: there is no path to a decryption that has not
   * already run the expiry, revocation, restriction, budget, policy and audit
   * steps.
   */
  #open(): Buffer {
    return this.#box!.open(this.klass, this.label);
  }

  /**
   * Take on a set of shared states.
   *
   * The only assignment to `#states`, so the guard list is never left behind
   * by a derivation that forgot it. A derivation that dropped the list would
   * hand back an unlimited copy of a value that was meant to be spent.
   */
  #adopt(states: readonly SensitiveStringState[], from?: Sensitive<SensitivityClass>): void {
    this.#states = states;

    // A derivative of one value reads exactly what that value reads.
    if (from !== undefined) {
      this.#guards = from.#guards;
      this.#runs = from.#runs;
      this.#slots = from.#slots;
      return;
    }

    const guards = orderGuards(states);
    this.#guards = guards;
    this.#runs = guards.length === 0 ? undefined : runsOf(guards);
    this.#slots = slotsOf(guards);
  }

  /**
   * The policy for this instance's sensitivity class, from its binding.
   *
   * A private method rather than a getter: a getter on the prototype is
   * shadowed by an own `policy` property on any unfrozen instance, and then
   * that object decides the redaction, the policy hook and constant-time
   * comparison, so a revoked value would render its plaintext with no guard
   * asked. No property of the instance decides which policy applies.
   */
  #policy(): SensitivityPolicy {
    return this.#binding.policyFor(this.klass);
  }

  /**
   * The earliest clear affecting this value: its own, or one that destroyed a
   * value it was derived from.
   *
   * Private for the reason the gate's checks are: the gate must not route its decision through a public `isCleared` that a subclass could
   * override. Reporting the earliest rather than the most recent means an error
   * says when the value stopped being usable rather than when the last clear in
   * its lineage happened to run.
   */
  #clearedFlag(): number | undefined {
    let earliest = this.#ownClearedAt;

    for (const state of this.#states) {
      const { clearedAt } = state;

      if (clearedAt !== undefined && (earliest === undefined || clearedAt < earliest)) {
        earliest = clearedAt;
      }
    }

    return earliest;
  }

  /**
   * Refuse an operation that needs a value this process has destroyed.
   *
   * Written once because three callers need it: the gate, and the two `'safe'`
   * readers that are exempt from the gate and have nothing to fall back on.
   */
  #refuseIfCleared(): void {
    const cleared = this.#clearedFlag();

    if (cleared !== undefined) {
      throw new ClearedSensitiveValueError(new Date(cleared), new Date(), this.label);
    }
  }

  /**
   * The sole accessor for #value.
   *
   * Feature-level checks such as expiry, revocation, and environment
   * restrictions belong here so no operation can bypass them. Redaction and
   * documented metadata reads stay available even when access is denied.
   */
  #readRawValue(
    access: RawValueAccess,
    ctx?: RevealContext,
    details: RevealDetails = REVEAL_AUDIT_DETAILS
  ): string {
    if (access === 'safe') {
      if (this.#box !== undefined) {
        // A safe read is one that needs no authorization, and a sealed value
        // has none to give: decrypting for a log line would put a plaintext
        // string in the heap on every logged object, which is the thing sealing
        // exists to avoid. Every safe caller in this class answers a sealed
        // value from `#redaction` or the box's `length` instead, so reaching here
        // is a bug in this file rather than a caller error, and throwing is
        // what turns "somebody added a fourth safe reader" into a test failure
        // instead of a silent per-call decrypt.
        throw new Error('internal: a safe read reached a sealed value');
      }

      return this.#value!;
    }

    const effectiveCtx = this.#gate(access, ctx, details);
    const value = this.#box === undefined ? this.#value! : this.#openString();
    const revealed = this.#binding.onReveal;

    if (revealed !== undefined && access === 'expose') {
      revealed(this, value, effectiveCtx, details);
    }

    return value;
  }

  /**
   * A sealed value's plaintext as a string, with the decrypted buffer it was
   * decoded from zeroed: the string is the one copy a string read leaves, and
   * the buffer would otherwise be a second in freed memory.
   */
  #openString(): string {
    const bytes = this.#open();

    try {
      return bytes.toString('utf8');
    } finally {
      bytes.fill(0);
    }
  }

  /**
   * The raw value as UTF-8 bytes, through the same gate and in the same order.
   *
   * The buffer belongs to the caller, which is the point: a sealed value
   * decrypts into it and an unsealed one encodes into it, so either way the
   * caller may zero it when it is done. That is what makes `equals()` and
   * `revealBytes()` leave nothing recoverable in process memory where a
   * string-returning read leaves one copy per call.
   *
   * Not implemented in terms of `#readRawValue`, and it must never be: a byte
   * read that produced a string on its way to a buffer would leave exactly the
   * copy it exists to avoid.
   */
  #readRawBytes(
    access: 'compare' | 'expose',
    ctx?: RevealContext,
    details: RevealDetails = REVEAL_AUDIT_DETAILS
  ): Buffer {
    const effectiveCtx = this.#gate(access, ctx, details);
    const bytes = this.#box === undefined ? Buffer.from(this.#value!, 'utf8') : this.#open();

    const revealed = this.#binding.onReveal;

    if (revealed !== undefined && access === 'expose') {
      // A thunk, so the only reader of it, development mode's opt-in partial
      // rendering, is also the only thing that can turn these bytes into a
      // string.
      revealed(this, () => bytes.toString('utf8'), effectiveCtx, details);
    }

    return bytes;
  }

  /**
   * Every check a read of the raw value has to pass, in the order it has to
   * pass them, ending with the audit record and the charge.
   *
   * Split out so the string reader and the byte reader run one implementation
   * rather than two that could drift. What is left to each of them afterwards
   * is only how the value is materialized.
   *
   * @returns The context the operation ran under, for the caller's own record.
   */
  #gate(
    access: 'compare' | 'expose',
    ctx: RevealContext | undefined,
    details: RevealDetails
  ): RevealContext | null {
    // A walk that is running a toJSON() on the object's behalf gets no raw
    // value: whatever the toJSON() returned would be logged as it is. Refused
    // before the deadline check, the policy and the audit hook, because a log
    // line asking is not an access and must fire none of them.
    if (access === 'expose' && isInsideRedaction()) {
      throw new RevealDuringRedactionError(this.klass, this.label);
    }

    // First of the lifecycle checks, ahead of revocation as well as expiry.
    // Two reasons, and neither is that a destruction outranks a revocation.
    // It is the only one of the three that reads a plain field: it cannot
    // fail, cannot allocate, and cannot call out of the process, where the
    // revocation check may consult an external registry. Asking a registry
    // about a value this process has already destroyed would let a registry
    // outage decide which refusal a destroyed value reports. And a lapse
    // invites a fresh fetch and a retry where a destruction says this code
    // holds a reference past its own teardown, which is the more useful thing
    // to be told when both are true.
    this.#refuseIfCleared();

    // The context the caller passed and nothing else: this class never reads an
    // ambient one. `SensitiveString` fills a missing context from the ambient
    // store in its own members before they reach here, so the one place an
    // ambient context exists is the facade. A policy hook and the audit hook
    // still receive `null` for none, as they always have.
    const effectiveCtx = ctx ?? null;
    const guards = this.#guards;
    const slots = this.#slots;

    // Every guard, slot by slot, before the policy hook and the audit hook: a
    // refused read is not a reveal, and must not be logged as one. Each slot's
    // own reason for its place:
    //
    // - `revoked` ahead of the deadline, because when both refuse, the
    //   revocation is the one worth reporting: expiry invites a renewal and a
    //   retry, and a revoked value must never look renewable. It is also the
    //   check that can consult something outside the process, so a caller sees
    //   the reason that came from there rather than a lapsed clock. One
    //   revocation guard per state, in the order the value adopted them.
    // - `expired`: the `ttl` guards decide all of a value's deadlines at once,
    //   so the earliest that has passed is reported and every expired source's
    //   `onExpire` fires.
    // - `environment` after the deadline and before the budget, the order the
    //   restriction was specified in. It checks a comparison too: rule R2 names
    //   `equals()` as a read for expiry, revocation and restrictions alike, so a
    //   value that may not be read in this region must not still be able to
    //   answer whether a guess matches it here.
    // - `destination` beside it, the other "where" check: that one asks where
    //   the process is, this one where the plaintext is about to go, from the
    //   context's `sink` and `host` tags. Exposing reads only: `equals()` sends
    //   the value nowhere, and every other access hands plaintext out of the
    //   library, hashing and a worker handoff included.
    // - `release`, the destination's second question: not where the bytes may
    //   go, but whether the recipient has been checked yet.
    // - `custom`, then `budget`, decided here and charged below for the same
    //   reason. A comparison is not charged and so is not refused by a spent
    //   budget either; it reads the value without disclosing it, and it is the
    //   operation the library wants used in place of a reveal.
    //
    // The package's own guard runs first in each slot, which is where its
    // inline check ran before it became a guard.
    if (guards.length !== 0) {
      checkGuards(guards, this.#runs, access, effectiveCtx ?? undefined, this.label);
    }

    // `access` is 'compare' or 'expose' by this function's signature: a `'safe'`
    // read never reaches here, so a policy is never asked to authorize a read
    // that only feeds redaction.
    refuseHookReturn(this.#policy().checkRevealAllowed?.(effectiveCtx, this, access), this.klass);

    if (access === 'expose') {
      effectiveCtx?.auditReveal?.(this, details, effectiveCtx);

      // After the audit hook, which is free to throw and stop the reveal: what
      // is counted, charged, and recorded is what actually reached the caller.
      // The two callers record what they materialized, after this returns and
      // after the decryption a sealed value still has to do.
      if (slots & HAS_COMMIT) {
        commitGuards(guards, access, BEFORE_BUDGET);
      }

      // Every state's exposure count, which `revealCount` reads whether or not
      // the value limits reveals. The limits themselves are the budget guards',
      // charged with the slot's commits below.
      for (const state of this.#states) {
        state.reveals++;
      }
    } else if (slots & HAS_COMMIT) {
      commitGuards(guards, access, BEFORE_BUDGET);
    }

    // The built-in budget is charged first within its slot, as it is checked
    // first. A commit is not expected to throw; one that does fails the access
    // with every commit before it already made.
    if (slots & HAS_COMMIT) {
      commitGuards(guards, access, BUDGET_ONLY);
    }

    return effectiveCtx;
  }

  /**
   * Two policy sets have no tighter-of-the-two to combine into, so a value
   * derived from sources bound by two factories is refused, not given the first
   * source's.
   */
  static #requireOneBinding(
    sources: readonly Sensitive<SensitivityClass>[],
    binding: PolicySource | undefined
  ): void {
    for (const source of sources) {
      Sensitive.#refuseForeign(source);
    }

    const first = sources[0];
    const expected = binding ?? (first === undefined ? undefined : first.#binding);

    for (const source of sources) {
      if (source.#binding !== expected) {
        throw new TypeError(
          'Sensitive: cannot derive one value from values bound by two different factories'
        );
      }
    }
  }

  /**
   * Construct a derived instance while retaining every source state object.
   */
  static #derived<D extends SensitivityClass>(
    value: string,
    klass: D,
    label: string | undefined,
    sources: readonly Sensitive<SensitivityClass>[]
  ): Sensitive<D> {
    const first = sources[0];

    if (first === undefined) {
      throw new TypeError('Sensitive: a derived value needs at least one source');
    }

    // One source is the common case: every operation but `concat()`, `hmac()`
    // with a protected key and the template tags. Its checks below are the
    // general ones with nothing left to loop over.
    const only = sources.length === 1 ? first : undefined;
    const binding = first.#binding;

    // Checked again here, after the callers that check before reading, so a
    // deriving method added later cannot skip it. A lone source has one
    // binding, and the read above was its brand check.
    if (only === undefined) {
      Sensitive.#requireOneBinding(sources, binding);
    }

    // A class the binding has no policy for, refused as the constructor
    // refuses it. A derivative skips the constructor's checks, and without this
    // it would be built and then fail every rendering, a log line included.
    // Only a new class needs asking: most derivations keep their source's.
    if (klass !== first.klass) {
      binding.policyFor(klass);
    }

    // Built with the base constructor alone, under the sources' bound class: a
    // subclass constructor would fix its own class, label or options and lose
    // the derived construction below, which is what makes a derivative share
    // its sources' state and refuse renewal.
    const derived = Reflect.construct(
      Sensitive,
      [value, klass, label, DERIVED_CONSTRUCTION],
      first.#boundClass
    ) as Sensitive<D>;
    // Rule R2's tighten-only principle applied to a storage decision, and the
    // bypass it exists to close is exact: without this, `secret.map(v => v)` on
    // a sealed value would hand back a well-formed instance holding the same
    // value as a plaintext string. Any source sealed seals the result, which is
    // also the pairwise rule for `concat()` and the template literals.
    //
    // It costs what it says: a `substring()` of a sealed value opens the box,
    // slices the string, and seals the slice, so a plaintext string for both
    // exists while it runs. Sealing does not make derivation cheap; it makes
    // the result of derivation stored the same way as its source.
    //
    // Placed here, in the one construction-side point every deriving method
    // routes through, so a method added later cannot forget it.
    const sealed =
      only !== undefined
        ? only.#box !== undefined
        : sources.some((source) => source.#box !== undefined);

    if (sealed) {
      // Every source has this binding, and a value is sealed only through its
      // binding's storage, so a sealed source means the storage is there.
      const storage = binding.storage;

      if (storage === undefined) {
        throw new Error('internal: a sealed source of a class that cannot seal');
      }

      // Required, not merely requested: `strict` is off in some processes, and
      // a derivative that quietly became a plaintext instance of a sealed
      // value's contents is exactly the bypass this block exists to close.
      derived.#seal(storage, value, true);
    }

    // A lone source's state arrays are already exactly what the derivative
    // needs. `#states` is assigned once and never mutated, and the state
    // objects are shared between derivatives by design.
    if (only !== undefined) {
      derived.#adopt(only.#states, only);
      return derived;
    }

    derived.#adopt(Sensitive.#distinctStates(sources));
    return derived;
  }

  /**
   * Every state of the sources, each once, in the order first met: a value
   * derived from two values that already share a state charges that state once
   * per read rather than twice.
   *
   * A value has a state per value it was built from, so nearly every list is
   * a handful long, and searching the list itself is cheaper than a `Set`,
   * which cost a `concat()` of two values about 70 ns. The `Set` is made once
   * the list is long, so joining a thousand values one by one stays linear in
   * each step.
   */
  static #distinctStates(
    sources: readonly Sensitive<SensitivityClass>[]
  ): readonly SensitiveStringState[] {
    const states: SensitiveStringState[] = [];
    let seen: Set<SensitiveStringState> | undefined;

    for (const source of sources) {
      for (const state of source.#states) {
        if (seen !== undefined) {
          if (!seen.has(state)) {
            seen.add(state);
            states.push(state);
          }
        } else if (!states.includes(state)) {
          states.push(state);

          if (states.length > SEARCHED_STATES) {
            seen = new Set(states);
          }
        }
      }
    }

    return states;
  }

  /**
   * Refuse a value of another copy where a binding is handed one, before its
   * private state is read. Anything else that is not a value of this copy
   * fails the read that follows with the engine's own `TypeError`, as before.
   */
  static #refuseForeign(value: unknown, operation?: string): void {
    if (typeof value !== 'object' || value === null || !(#box in value)) {
      refuseForeignCopy(value, operation);
    }
  }

  static {
    bindings.set(this, Object.freeze({ cls: this, binding: classBinding(BASE_POLICIES) }));

    // The private access is deferred to call time on purpose. A CommonJS emit
    // rewrites the class name inside the class body to a temporary that is only
    // assigned once the class definition completes, so reading `#derived` here
    // would fail the brand check.
    deriveSensitiveString = (value, klass, label, sources) =>
      Sensitive.#derived(value, klass, label, sources);
    requireOneBinding = (sources, binding) => {
      Sensitive.#requireOneBinding(sources, binding);
    };
    serializeSensitiveString = (value, ctx, details) => {
      Sensitive.#refuseForeign(value, 'toWorkerPayload');
      return value.#serialize(ctx, details, 'handoff');
    };
    renderStructureRedaction = (value) => {
      try {
        return (value as Sensitive<SensitivityClass>).#render('structure');
      } catch {
        return undefined;
      }
    };
    checkHandoff = (value) => {
      Sensitive.#refuseForeign(value, 'toWorkerPayload');
      if (value.#guards.length !== 0) {
        value.#encodeGuards('handoff');
      }
    };
    renewGuard = (value, guard, request, ctx) => {
      Sensitive.#refuseForeign(value, 'renewGuard');
      value.#renewGuard(guard, request, ctx);
    };
    renewOwned = (value, kind, request, ctx, missing) => {
      Sensitive.#refuseForeign(value, 'renew');
      value.#renewOwned(kind, request, ctx, missing);
    };
    guardsOf = (value) => {
      Sensitive.#refuseForeign(value, 'guardsOf');
      const own = value.#own?.guards ?? [];
      return Object.freeze(
        value.#guards.map((handle) => Object.freeze({ guard: handle, owned: own.includes(handle) }))
      );
    };
    builtinHooksOf = (value, kind, owned) => {
      Sensitive.#refuseForeign(value, 'guardsOf');
      // `#own` read first, as `guardsOf()` reads it, so a non-value fails on
      // the same field and with the same message as it did there.
      const among = owned ? (value.#own?.guards ?? NO_GUARDS) : undefined;
      return builtinHooksOfKind(value.#guards, kind, among);
    };
    policyOf = (value) => {
      Sensitive.#refuseForeign(value, 'policyOf');
      return Object.freeze({ ...value.#policy() });
    };
    readExposed = (value, ctx, details) => {
      Sensitive.#refuseForeign(value, details?.operation);
      return value.#readRawValue('expose', ctx, details);
    };
    readExposedBytes = (value, ctx, details) => {
      Sensitive.#refuseForeign(value, details?.operation);
      return value.#readRawBytes('expose', ctx, details);
    };
    livePolicyOf = (value) => {
      Sensitive.#refuseForeign(value);
      return value.#policy();
    };
    classPolicyOf = (value, klass) => {
      Sensitive.#refuseForeign(value);
      return value.#binding.policyFor(klass);
    };
    sealedOf = (value) => {
      Sensitive.#refuseForeign(value);
      return value.#box !== undefined;
    };
    deserializeSealedUnder = (cls, serialized) =>
      Sensitive.#deserializeUnder(cls, serialized, true);
  }

  /**
   * Renew through one of this value's own guards, in `renew()`'s order:
   * refuse a cleared value, then a guard the value does not own, then run every
   * guard's `'renew'` check, then the guard's own plan, then the policy, then
   * the audit hook, and only then make the renewal.
   *
   * The plan comes from the guard's own hook, so no caller can make the audit
   * hook record a renewal that does not happen.
   */
  #renewGuard(guard: Guard, request: unknown, ctx: RevealContext | undefined): void {
    this.#refuseIfCleared();

    const hooks = hooksFor(guard);

    if (hooks === undefined || !this.#guards.includes(guard)) {
      throw new TypeError(
        "renewGuard: the guard is not one of this value's guards; pass a handle from guardsOf(value)"
      );
    }

    // A derivative shares its sources' guards and owns none, which is how a
    // renewal of a derivative is refused, as `renew()` refuses one.
    if (!(this.#own?.guards.includes(guard) ?? false)) {
      throw new RenewalNotAllowedError('derived', this.label);
    }

    if (hooks.planRenewal === undefined) {
      throw new TypeError(`renewGuard: a guard of kind '${guardKind(guard)}' has nothing to renew`);
    }

    this.#checkRenewal(ctx);
    this.#planAndRenew(guard, hooks, request, ctx ?? null);
  }

  /** `renewOwned()`; see there. */
  #renewOwned(
    kind: string,
    request: unknown,
    ctx: RevealContext | undefined,
    missing: (label: string | undefined) => Error
  ): void {
    // Renewal reads nothing, so it does not route through the gate, and
    // without this a value that no longer exists would still have its deadline
    // moved. Ahead of the ownership check as well, and ahead of everything
    // else here for the same reason the gate puts it first: whatever else is
    // true of a destroyed value, extending its life is not a thing to report
    // success for.
    this.#refuseIfCleared();

    const own = this.#own;

    if (own === undefined) {
      throw new RenewalNotAllowedError('derived', this.label);
    }

    this.#checkRenewal(ctx);

    const guard = own.guards.find((candidate) => guardKind(candidate) === kind);
    const hooks = guard === undefined ? undefined : hooksFor(guard);

    if (guard === undefined || hooks?.planRenewal === undefined) {
      throw missing(this.label);
    }

    this.#planAndRenew(guard, hooks, request, ctx ?? null);
  }

  /**
   * The guard's plan, then the policy and the audit hook, then the renewal:
   * a refused plan is never audited, and a sink that throws stops it.
   */
  #planAndRenew(
    guard: Guard,
    hooks: GuardHooks,
    request: unknown,
    effectiveCtx: RevealContext | null
  ): void {
    const plan = hooks.planRenewal!(request);

    if (typeof plan !== 'object' || plan === null || typeof plan.commit !== 'function') {
      throw new TypeError(
        `renewGuard: the '${guardKind(guard)}' guard's planRenewal() must return { details, commit }`
      );
    }

    this.#authorizeRenewal(effectiveCtx, plan.details);
    plan.commit();
  }

  /**
   * The redaction, rendered, and reported to the observers as one rendering on
   * the named surface.
   *
   * The one place a marker is produced for a caller, so `toString()`,
   * `toJSON()`, the inspect hook and the structure walkers all count the same
   * way and none of them can be observed differently from the others.
   */
  #render(surface: RedactionSurface): string {
    // An instance that destroyed its own value renders the snapshot `clear()`
    // took from it. One that only inherited a clear still holds its own copy
    // and redacts that live, which is why the `'safe'` path stays exempt from
    // the cleared check: logging a sensitive value must never throw, and an
    // error handler doing `logger.error({ err, token })` on a cleared token
    // would otherwise lose the diagnostic it was writing.
    const rendering = this.#redaction ?? this.#policy().redact(this.#readRawValue('safe'));

    // After the rendering rather than before, so a policy whose `redact`
    // throws reports nothing: nothing was written. The observer is told the
    // value and the surface, never `rendering`, which under a deterministic
    // policy is a pseudonym of the value. A class with no observer pays one
    // property read.
    const rendered = this.#binding.onRender;

    if (rendered !== undefined) {
      rendered(this, surface);
    }

    return rendering;
  }

  /**
   * Returns the redacted form of this value.
   * Safe for logging and display.
   */
  toString(): string {
    return this.#render('toString');
  }

  /**
   * Returns the redacted form for JSON serialization.
   * Automatically called by JSON.stringify().
   */
  toJSON(): string {
    return this.#render('toJSON');
  }

  /**
   * Refuses BSON serialization.
   *
   * Called by the BSON encoder under every MongoDB write and every filter, on
   * the ODM and the raw driver alike. It throws rather than redacting because
   * BSON is a persistence and matching format: see {@link SensitiveBsonError}
   * for why the two serializers differ, and why the silent outcome this
   * replaces is worse than a leak.
   *
   * Nothing but a BSON encoder calls this, so it costs nothing on any other
   * path.
   */
  toBSON(): never {
    throw new SensitiveBsonError(this.klass, this.label);
  }

  /**
   * Custom inspect for Node.js util.inspect() and console.log().
   * Displays the class, optional label, redacted value, and expiry state.
   *
   * The redacted form stays exactly what the class policy produces: expiry is
   * reported next to it rather than in place of it, so a custom redaction is
   * never replaced by a lifecycle marker. Inspecting is not an access, so this
   * does not fire `onExpire`, and it neither calls out to an external
   * revocation registry nor latches what it finds: a log line must not make a
   * network call, and a value that was only printed has not been used.
   */
  [NODE_INSPECT_SYMBOL](): string {
    const klassLabel = this.label ? `${this.klass}:${this.label}` : this.klass;
    // In the order the gate would refuse them, so a value that is both cleared
    // and expired reads as the error it would raise followed by the one it
    // would not.
    const cleared = this.#clearedFlag() !== undefined ? ' CLEARED' : '';
    // ` REVOKED`, ` EXPIRED` and ` EXHAUSTED`, from the package's guards, in
    // the order of the guards, which is the gate's.
    const guarded = this.#guards.length === 0 ? '' : markersOf(this.#guards);
    return `SensitiveString<${klassLabel}> { ${this.#render('inspect')}${cleared}${guarded} }`;
  }

  /**
   * Returns the raw (unredacted) value.
   *
   * Triggers audit logging if a RevealContext is active.
   *
   * @param ctx - Optional explicit reveal context.
   * @throws If policy checking fails.
   * @throws ExpiredSensitiveValueError If the value has expired.
   * @throws RevokedSensitiveValueError If the value has been revoked, or a registry it consults cannot be reached.
   * @throws RevealLimitExceededError If `maxReveals` has been reached.
   * @throws RevealRateLimitError If `maxRevealsPerWindow` has been reached within the window.
   */
  reveal(ctx: RevealContext | undefined): string {
    return this.#readRawValue('expose', ctx);
  }

  /**
   * Returns the raw (unredacted) value as UTF-8 bytes, in a buffer the caller
   * owns and should zero.
   *
   * A reveal in every sense the gate cares about: same checks, same order, same
   * audit record, and it counts against a reveal budget exactly as
   * {@link reveal} does. What differs is only the representation, and that
   * difference is the whole reason it exists.
   *
   * A string-returning reveal leaves one copy of the plaintext in process
   * memory that garbage collection does not remove, and the copies accumulate:
   * a thousand `reveal()` calls on a sealed value leave about a thousand. This
   * returns bytes the caller can overwrite, so a thousand calls can leave none.
   *
   * Works on an unsealed value too, which encodes rather than decrypts, so a
   * caller need not know how the value is stored to use the careful path.
   *
   * @param ctx - Optional explicit reveal context.
   * @throws ClearedSensitiveValueError If the value, or one it was derived from, has been cleared.
   * @throws ExpiredSensitiveValueError If the value has expired.
   * @throws RevokedSensitiveValueError If the value has been revoked, or a registry it consults cannot be reached.
   * @throws RevealLimitExceededError If `maxReveals` has been reached.
   * @throws SealingKeyDestroyedError If `destroySealingKey()` has run since this value was sealed.
   * @throws SealedValueIntegrityError If the stored box, its class or its label was modified.
   *
   * @example
   * ```ts
   * const bytes = token.revealBytes(ctx);
   * try {
   *   socket.write(bytes);
   * } finally {
   *   bytes.fill(0);
   * }
   * ```
   */
  revealBytes(ctx: RevealContext | undefined): Buffer {
    return this.#readRawBytes('expose', ctx);
  }

  /**
   * The checks a renewal runs before its plan: the ones that refuse whatever
   * the plan would be. Shared by `renewGuard()` and `renewOwned()`, so a
   * guard's renewal cannot skip what the deadline's own renewal is held to.
   */
  #checkRenewal(ctx: RevealContext | undefined): void {
    // Renewal does not read the value, so it does not go through the gate, and
    // without this a revoked value could still have its deadline extended. The
    // revocation guards refuse a renewal for that reason, first in their slot.
    //
    // Every slot, in order. A guard on reading passes a renewal, which reads
    // nothing; a guard that decides who may extend a value refuses here. The
    // `restrictions` guard, first in the environment slot, is one: renewal does
    // not read the value, so nothing else here consults the environment, and
    // without it a process the value forbids could keep extending its life.
    const guards = this.#guards;

    if (guards.length !== 0) {
      checkGuards(guards, this.#runs, 'renew', ctx, this.label);
    }
  }

  /**
   * Ask the policy under `'renew'`, then audit. Runs after the plan, so a
   * refused plan is never audited, and before the renewal is made, so a sink
   * that throws stops it.
   */
  #authorizeRenewal(effectiveCtx: RevealContext | null, details: RevealDetails): void {
    // Renewal reads no value, so it does not go through the gate, but it is
    // still an operation a policy may refuse.
    refuseHookReturn(this.#policy().checkRevealAllowed?.(effectiveCtx, this, 'renew'), this.klass);
    effectiveCtx?.auditReveal?.(this, details, effectiveCtx);
  }

  /**
   * Destroy this instance's copy of the plaintext, permanently.
   *
   * What it does is narrow, and the first paragraph of the documentation is the
   * right place to say so: it drops **the library's** reference to the string
   * and refuses every later read. It is not zeroing. JavaScript cannot
   * overwrite the backing store of a string it holds a reference to, and
   * whether the library's was the last reference is a property of the calling
   * code rather than of this method.
   *
   * ```ts
   * // Works: the library's copy is the only copy.
   * const password = new SensitiveString(await kms.decrypt(blob), 'credential', 'db_password');
   * await connect(password.reveal(ctx));
   * password.clear();
   *
   * // Does nothing while the handler still holds req.body: req.body.token and
   * // the instance's value are the same string object.
   * const token = new SensitiveString(req.body.token, 'credential');
   * token.clear();
   * ```
   *
   * The second shape is not fixable from inside the library, and no boundary
   * integration fixes it either: a body has to be parsed into strings before
   * any field can be classified. The fix belongs to the caller, which is to
   * drop or delete the source property once the value is wrapped.
   *
   * Derivatives are refused, not released. Clearing an owner refuses every
   * value derived from it, because they share the state object this writes;
   * clearing a derivative refuses only that derivative, because it has no
   * shared state of its own to write. The traffic also runs the other way: a
   * derivative of 13 characters or more is a V8 `SlicedString` pinning its
   * origin's entire backing store, and a `concat()` result pins both operands,
   * so an origin's `clear()` releases nothing at all until the derivatives are
   * cleared too. Clear them, or turn on `trackInstances` and let
   * `clearAllSensitiveValues()` find the ones you no longer hold.
   *
   * Redaction keeps working: `toString()`, `toJSON()` and `inspect()` render
   * the rendering this snapshotted from the live value, so logging a cleared
   * value never throws. `length` and `isEmpty()` refuse instead of answering
   * `0` and `true`, which would be wrong rather than degraded.
   *
   * No policy is consulted. Clearing reduces exposure, so there is no
   * confidentiality outcome a denial would protect, and the same caller could
   * drop the reference by letting it go out of scope. It is audited, after the
   * fact, with anything the sink throws swallowed.
   *
   * Irreversible, and idempotent per instance: a second call on the same
   * instance changes nothing and reports nothing. A derivative whose origin was
   * cleared has still not dropped its own copy, so `clear()` on it is not a
   * no-op.
   *
   * @param ctx - The reveal context to audit under, or `undefined` for none. `SensitiveString`
   *   fills a missing one from the ambient context; this class reads none.
   *
   * @example
   * ```ts
   * token.clear();
   * token.isCleared;   // true
   * token.toString();  // '[REDACTED:credential]', unchanged
   * token.reveal();    // throws ClearedSensitiveValueError
   * ```
   */
  clear(ctx: RevealContext | undefined): void {
    // Guarded on this instance's own clear, never on the inherited flag. A
    // derivative whose origin was cleared is already refused for every read,
    // and still holds its own copy of the plaintext and its own pin on the
    // origin's, so it still has work to do here. Guarding on #clearedFlag()
    // would return early for every derivative a bulk clear reaches after its
    // origin, which is precisely the set that function exists to reach.
    if (this.#ownClearedAt !== undefined) {
      return;
    }

    const now = Date.now();
    const own = this.#own;

    // Taken from the live value, immediately before it is dropped, so
    // toString() keeps answering afterwards. The 'safe' path is exempt from the
    // cleared check, so this works on an instance that inherited a clear too.
    //
    // A custom redact that throws must not leave the value uncleared: refusing
    // to destroy a secret because its renderer is broken is the wrong way to
    // fail. The fallback is the marker the class would have emitted anyway.
    // A sealed value captured its rendering at construction and has no live
    // value to take one from now, so it keeps the one it has. The `'safe'` read
    // below would throw on it.
    if (this.#redaction === undefined) {
      try {
        this.#redaction = this.#policy().redact(this.#readRawValue('safe'));
      } catch {
        this.#redaction = `[REDACTED:${this.klass}]`;
      }
    }

    this.#ownClearedAt = now;

    if (own !== undefined) {
      // Only an owner writes shared state. A derivative shares its sources'
      // state by reference, so writing it would destroy the value it came from.
      own.clearedAt = now;
    }

    // For an unsealed value this drops the library's reference and nothing
    // more: JavaScript cannot overwrite a string's backing store, so the
    // plaintext survives in process memory until the collector reclaims the
    // page and something else reuses it.
    //
    // For a sealed one the box is zeroed first, which is the difference sealing
    // makes to this method. The bytes are actually overwritten, so a dump taken
    // afterwards holds neither the value nor anything that could become it,
    // which is what turns `clear()` from best-effort into an erase.
    this.#box?.erase();
    this.#box = undefined;
    this.#value = '';

    try {
      // After the state change, which is the inverse of renew()'s order and the
      // same as revoke()'s. renew() audits first so a sink that throws stops the
      // extension; a clear is not something a sink may veto, and a sink that
      // fails must not make it look as though the destruction did not happen.
      ctx?.auditReveal?.(this, { operation: 'clear', propagated: own !== undefined }, ctx);
    } catch {
      // See above. The value is already gone.
    }
  }

  /**
   * Whether this value has been destroyed, by its own `clear()` or by one on a
   * value it was derived from.
   */
  get isCleared(): boolean {
    return this.#clearedFlag() !== undefined;
  }

  /**
   * When this value was destroyed, or `undefined` when it was not.
   *
   * The earliest clear affecting it, so a derivative cleared after its origin
   * reports the origin's time: that is when it stopped being usable.
   */
  get clearedAt(): Date | undefined {
    const cleared = this.#clearedFlag();
    return cleared === undefined ? undefined : new Date(cleared);
  }

  /**
   * How many times this value has been exposed.
   *
   * Counted for every value, whether or not it limits reveals. An exposure is
   * what an audit hook sees: `reveal()`, `mask()`, `hash()`, `hmac()`,
   * `serialize()`, `map()`, and the string, regex, and template operations, one
   * per call. An `hmac()` with a protected key counts once against the value
   * and once against the key. `equals()` is
   * not, because a comparison reads the value without disclosing it, and
   * neither is redaction. A read the gate refused, or one an audit hook stopped
   * by throwing, is not counted: a denied reveal is not a reveal.
   *
   * A derived value reports the highest count among the values it was built
   * from, which is the one nearest a limit.
   */
  get revealCount(): number {
    let highest = 0;

    for (const state of this.#states) {
      if (state.reveals > highest) {
        highest = state.reveals;
      }
    }

    return highest;
  }

  /**
   * Compare this value with a string or another sensitive value.
   *
   * Uses constant-time comparison when either operand's class requires it, as
   * 'credential' does, to prevent timing attacks. The receiver alone used to
   * decide, so `input.equals(storedCredential)` compared with `===` while
   * `storedCredential.equals(input)` did not, and which side of the call a
   * credential lands on is not a decision anyone makes on purpose.
   *
   * @param other - The value to compare against
   * @param ctx - Optional reveal context for policy checks
   * @returns true if values are equal
   * @throws TypeError If `other` is neither a string nor a sensitive value, a
   *   Buffer included, before either value is read.
   *
   * @remarks
   * The constant-time path hides the stored value's contents, and hides its
   * length to the granularity of a SHA-256 block: a comparand of the wrong
   * length costs what a comparand of the right length costs, and a stored
   * value of 8 bytes costs what one of 55 costs. See `compare.ts` for why that
   * needs more than `timingSafeEqual` alone, and for what it still leaves.
   */
  equals(other: string | Sensitive<SensitivityClass>, ctx: RevealContext | undefined): boolean {
    // The declared signature allows a string or an instance, and every path
    // refuses anything else before either value is read, so a refused
    // comparand is neither audited nor checked against the policy. Each path
    // used to answer on its own: `createHmac` takes a Buffer or a typed array,
    // so the constant-time string path compared one by its bytes and called a
    // credential equal to `Buffer.from(itself)`; `===` answered `false` for
    // the same comparand; and the sealed path raised. `undefined` raised on
    // the constant-time path alone. A comparison that answers at all for a
    // comparand nobody meant to pass is the wrong outcome for this method, and
    // which answer it gave depended on the class and on sealing.
    if (typeof other !== 'string' && !isSensitiveValue(other, 'equals')) {
      throw new TypeError(
        `equals expects a string or a sensitive value; received ${describeNonString(other)}`
      );
    }

    if (this.#box !== undefined || (other instanceof Sensitive && other.#box !== undefined)) {
      return this.#equalsBytes(other, ctx);
    }

    const value = this.#readRawValue('compare', ctx);
    const rawOther = other instanceof Sensitive ? other.#readRawValue('compare', ctx) : other;
    const constantTime =
      this.#policy().requireConstantTimeEquals === true ||
      (other instanceof Sensitive && other.#policy().requireConstantTimeEquals === true);

    if (constantTime) {
      return constantTimeEquals(value, rawOther);
    }

    return value === rawOther;
  }

  /**
   * Compare without either side becoming a plaintext string.
   *
   * The reason this path exists rather than reusing the string one: a thousand
   * comparisons of a sealed credential leave nothing recoverable in process
   * memory, where a thousand `reveal()` calls leave about a thousand copies.
   * For a login endpoint, which is the archetypal `credential` workload, that
   * makes sealing an improvement rather than a trade.
   *
   * The comparison is constant time whether or not either policy asks for it.
   * Once both operands are buffers the alternative is `Buffer.equals`, a length
   * check followed by a `memcmp`, which is the variable-time shape `compare.ts`
   * exists to avoid; and a caller who opted into sealing has already accepted
   * microsecond-scale costs, so the branch on the policy buys nothing worth its
   * asymmetry. The unsealed path above is untouched, so nothing changes for a
   * caller who did not opt in.
   */
  #equalsBytes(other: string | Sensitive<SensitivityClass>, ctx?: RevealContext): boolean {
    const mine = this.#readRawBytes('compare', ctx);
    let theirs: Buffer | undefined;

    try {
      // `equals()` refused any other comparand before this ran. Leaving that to
      // `Buffer.from` would be worse than it looks: `Buffer.from([])` is a
      // valid empty buffer, so an array would silently become bytes.
      theirs =
        other instanceof Sensitive
          ? other.#readRawBytes('compare', ctx)
          : Buffer.from(other, 'utf8');

      return constantTimeEqualsBytes(mine, theirs);
    } finally {
      // Both operands are this method's own: `#readRawBytes` hands back a
      // buffer the caller owns, and the string branch encodes into a fresh one.
      // Zeroing them is what makes row twelve of the design's measurement true,
      // and the `finally` is so a throwing comparand does not skip it.
      mine.fill(0);
      theirs?.fill(0);
    }
  }

  /**
   * Get the length of the raw value.
   * Note: Length is generally not considered sensitive for most use cases.
   *
   * @throws ClearedSensitiveValueError If the value, or one it was derived from, has been cleared. `0` would be a wrong answer, not a degraded one.
   */
  get length(): number {
    // The `'safe'` path is exempt from the cleared check so redaction survives
    // one, and this reader has nothing to fall back on: after a clear it would
    // answer `0` from the empty string. That is a wrong answer rather than a
    // degraded one, and a caller branching on `if (!token.length)` would read a
    // destroyed credential as an absent one.
    this.#refuseIfCleared();
    return this.#rawLength();
  }

  /**
   * The length in UTF-16 code units, without deciding whether the caller may
   * have it.
   *
   * A sealed value answers from the count captured at construction. Decoding
   * the box to measure it would put a plaintext string in the heap for a
   * question this library documents as not sensitive, which is the trade
   * sealing exists to refuse.
   *
   * Private, so `isEmpty()` does not route its answer through a public `length`
   * a subclass could override, for the reason `#clearedFlag` is private.
   */
  #rawLength(): number {
    const box = this.#box;
    return box !== undefined ? box.length : this.#readRawValue('safe').length;
  }

  /**
   * Check if the raw value is empty.
   *
   * @throws ClearedSensitiveValueError If the value, or one it was derived from, has been cleared. `true` would be a wrong answer, not a degraded one.
   */
  isEmpty(): boolean {
    this.#refuseIfCleared();
    return this.#rawLength() === 0;
  }

  /**
   * Serialize for secure service boundary transmission.
   *
   * ⚠️ RETURNS RAW VALUE - DO NOT LOG ⚠️
   *
   * Intended for mTLS/encrypted transmission only.
   *
   * A deadline travels with the value, so a token with five minutes left still
   * has five minutes left on the other side. The receiver enforces it against
   * its own clock: a receiver whose clock runs ahead of the sender's rejects the
   * value early, which is the direction to fail in. Renewal permission and
   * renewal counts do not travel, so a payload cannot grant the right to extend
   * a credential's lifetime.
   *
   * A revoked value is not transmittable: reading it to build the payload goes
   * through the same gate as any other read, so this throws rather than
   * emitting the wire format's `revoked` flag. That flag is for the receiving
   * side, and `deserialize()` honours it.
   *
   * Environment restrictions travel too, so a value that may only be read in
   * the EU is still restricted to the EU on the other side. A restriction that
   * is a function does not travel and cannot: such a value refuses to
   * serialize rather than arriving with half of its restriction enforced.
   *
   * Destination bindings travel as well, and serializing is itself a reveal
   * toward wherever the payload is going: a bound value serializes only under
   * a context whose tags name a sink or host the binding allows.
   *
   * @param ctx - Optional context for audit/permission checks
   * @throws ExpiredSensitiveValueError If the value has expired.
   * @throws RevokedSensitiveValueError If the value has been revoked.
   * @throws EnvironmentRestrictedError If this environment may not read the value.
   * @throws DestinationRestrictedError If the context names no destination the value allows.
   * @throws UnserializableRestrictionError If the value carries a custom restriction.
   */
  serialize(ctx: RevealContext | undefined): SerializedSensitiveString {
    return this.#serialize(ctx, REVEAL_AUDIT_DETAILS, 'serialize');
  }

  /**
   * The wire form, read under the given audit record.
   *
   * `serialize()` reports a reveal; a handoff to another thread reports itself
   * as one, through `serializeSensitiveString`. Same gate, same access kind.
   */
  #serialize(
    ctx: RevealContext | undefined,
    details: RevealDetails,
    to: GuardWireTarget
  ): SerializedSensitiveString {
    // Before the read, so a value that cannot cross intact is refused without
    // being revealed or audited: a guard whose kind gives it no wire form, and
    // a custom restriction, which the environment kind refuses because a
    // function has no wire form and emitting the declarative half would hand
    // the receiver a value it believes it has fully checked. Each kind answers
    // once for all of this value's guards of it.
    const guardFields = this.#encodeGuards(to);

    const value = this.#readRawValue('expose', ctx, details);
    const serialized: SerializedSensitiveString = {
      __sensitive: true as const,
      klass: this.klass,
      value,
    };

    if (this.label !== undefined) {
      serialized.label = this.label;
    }

    // Last, and only fields the kind declared: the factory refused any kind
    // that claims a field written above.
    if (guardFields !== undefined) {
      Object.assign(serialized, guardFields);
    }

    return serialized;
  }

  /** This value's guards on the wire, or a refusal; reads no value. */
  #encodeGuards(to: GuardWireTarget): Readonly<Record<string, unknown>> | undefined {
    return encodeGuards(this.#binding.kinds, this.#guards, to, this.label);
  }

  /**
   * Reconstruct a SensitiveString from a serialized form.
   *
   * @param serialized - The serialized form (potentially untrusted data from external source).
   * @throws If the serialized form is invalid or missing required fields.
   * @throws If the klass is not a registered sensitivity class.
   */
  static deserialize<C extends SensitivityClass>(serialized: unknown): Sensitive<C> {
    return Sensitive.#deserializeUnder(this, serialized, false) as Sensitive<C>;
  }

  /**
   * `deserialize()` under `cls`, sealed when `sealed` is set. Only the worker
   * handoff asks for a sealed rebuild, through `deserializeSealedUnder`; the
   * wire format itself says nothing about storage.
   */
  static #deserializeUnder(
    cls: BoundClass,
    serialized: unknown,
    sealed: boolean
  ): Sensitive<SensitivityClass> {
    // Type guard for runtime validation of untrusted data
    if (
      typeof serialized !== 'object' ||
      serialized === null ||
      !('__sensitive' in serialized) ||
      serialized.__sensitive !== true
    ) {
      throw new Error('Invalid SerializedSensitiveString: missing __sensitive marker');
    }
    if (!('value' in serialized) || typeof serialized.value !== 'string') {
      throw new Error('Invalid SerializedSensitiveString: value must be a string');
    }
    if (!('klass' in serialized) || typeof serialized.klass !== 'string') {
      throw new Error('Invalid SerializedSensitiveString: klass must be a string');
    }

    // Validate that klass is a registered sensitivity class
    const bound = resolveBinding(cls);

    if (!bound.binding.hasPolicy(serialized.klass as SensitivityClass)) {
      throw new Error(
        `Invalid SerializedSensitiveString: unknown sensitivity class '${serialized.klass}'`
      );
    }

    if (
      'label' in serialized &&
      serialized.label !== undefined &&
      typeof serialized.label !== 'string'
    ) {
      throw new Error('Invalid SerializedSensitiveString: label must be a string or undefined');
    }

    if (
      'label' in serialized &&
      typeof serialized.label === 'string' &&
      serialized.label.length > MAX_LABEL_LENGTH
    ) {
      throw new Error(
        `Invalid SerializedSensitiveString: label is longer than ${MAX_LABEL_LENGTH} characters`
      );
    }

    const label =
      'label' in serialized && typeof serialized.label === 'string' ? serialized.label : undefined;

    // The class's kinds turn their fields back into specs, which the
    // constructor then shapes under this side's policy like a caller's. A class
    // made by the factory also refuses a field it cannot account for.
    const guards = decodeGuards(
      bound.binding.kinds,
      serialized,
      label,
      bound.binding.refuseUnknownFields
    );
    const options = sealed
      ? guards.length === 0
        ? { sealed: true }
        : { guards, sealed: true }
      : guards.length === 0
        ? undefined
        : { guards };

    return Reflect.construct(
      Sensitive,
      [serialized.value, serialized.klass, label, options],
      bound.cls
    ) as Sensitive<SensitivityClass>;
  }

  /**
   * Create a SensitiveString if the input is truthy, otherwise return null.
   * Useful for optional fields.
   */
  /**
   * Create a sealed SensitiveString from bytes, without the value ever becoming
   * a JavaScript string.
   *
   * The reason to reach for this over the ordinary constructor: a string passed
   * to the constructor survives in process memory after the instance drops it,
   * permanently as far as a core dump is concerned, because JavaScript cannot
   * overwrite a string's backing store. A value that arrives as bytes, from a
   * KMS client or a secrets manager, need never become one.
   *
   * **`bytes` is zeroed before this returns.** A caller that needs to keep them
   * must copy first. That is the point of the method rather than a side effect
   * of it: leaving the caller's buffer intact would move the exposure rather
   * than remove it.
   *
   * Seals unconditionally, so it refuses `{ sealed: false }` rather than
   * accepting an option that contradicts its only purpose. Every other option
   * behaves as it does on the constructor.
   *
   * One exception to the promise, and it is the policy's doing rather than this
   * method's. A sealed value's redacted rendering is captured at construction,
   * and there is no live value here to capture it from. When the class policy's
   * rendering ignores its argument, which every default one does, that costs
   * nothing. When the policy reads the value, which is exactly what
   * deterministic redaction is for, the bytes are decoded once so the tag is the
   * tag of this value rather than the shared tag of the empty string, and that
   * one plaintext string is then in process memory for good. A process that
   * wants both `fromBuffer`'s guarantee and a value-derived rendering cannot
   * have both, and this resolves it in favour of a rendering that is not
   * silently wrong.
   *
   * @param bytes - The value as UTF-8 bytes. Zeroed before this returns.
   * @param klass - The sensitivity classification.
   * @param label - Optional label for audit and compliance.
   * @param options - Shared options, as on the constructor.
   * @throws TypeError If `bytes` is not a Buffer, if it is not valid UTF-8, if `options.sealed` is false, or if the class cannot seal (a class from `createSensitive()` not given `{ storage: sealedStorage }`).
   * @throws SealingUnavailableError If this process cannot seal.
   *
   * @example
   * ```ts
   * const bytes = await kms.decryptToBuffer(blob);   // a Buffer, never a string
   * const password = SensitiveString.fromBuffer(bytes, 'credential', 'db_password');
   * // `bytes` is now zeroed.
   * ```
   */
  static fromBuffer<C extends SensitivityClass>(
    bytes: Buffer,
    klass: C,
    label?: string,
    options?: ClassOptions
  ): Sensitive<C> {
    if (!Buffer.isBuffer(bytes)) {
      throw new TypeError(`fromBuffer expects a Buffer; received ${describeNonString(bytes)}`);
    }

    if (options?.sealed === false) {
      throw new TypeError(
        'fromBuffer always seals; pass the value to the constructor ' +
          'instead of asking for { sealed: false }'
      );
    }

    const bound = resolveBinding(this);
    const storage = bound.binding.storage;

    if (storage === undefined) {
      throw new TypeError(
        'fromBuffer: this class cannot seal a value; give createSensitive() ' +
          '{ storage: sealedStorage }'
      );
    }

    // Before the bytes are measured or a policy that reads the value decodes
    // them, so a misspelled option costs neither a plaintext string nor the
    // caller's buffer. The options are then copied with `ownOptions()`, which
    // keeps an inherited or non-enumerable key that a spread would drop.
    if ((options as unknown) !== undefined && (options as unknown) !== null) {
      refuseUnknownOptions(options, bound.binding.fromOptions !== undefined);
    }
    const given = ownOptions(options);

    // Before construction, so a rejected buffer leaves no instance behind, and
    // a walk rather than a decode: `new TextDecoder('utf-8', { fatal: true })`
    // would validate by producing exactly the plaintext string this method
    // exists to avoid. Invalid sequences have to be refused rather than
    // replaced, because U+FFFD substitution changes both the value a later
    // reveal returns and the length reported for it.
    const codeUnits = storage.measure(bytes);

    // A sealed value's redacted rendering is captured at construction, and there
    // is no live value here to capture it from. A policy whose rendering ignores
    // its argument, which every default one does, is happy with the empty
    // string. One that reads the value, which is what deterministic redaction
    // is, would otherwise give every value built this way the single shared
    // correlation tag of `redact('')`, which is worse than no tag at all.
    //
    // So the plaintext is decoded only for a policy that reads it, and that
    // process pays one permanent plaintext copy in process memory for the
    // rendering it asked for. Documented above, and it is the one case where
    // this method cannot keep its whole promise.
    const rendered = redactionReadsValue(bound.binding.policyFor(klass))
      ? bytes.toString('utf8')
      : '';

    try {
      // Constructed empty and sealed afterwards from the caller's bytes. The
      // constructor takes a string, so passing the value through it is the one
      // thing this method may not do; `sealed: false` here keeps it from
      // sealing the empty string on the way past.
      const instance = Reflect.construct(
        Sensitive,
        ['', klass, label, { ...given, sealed: false }],
        bound.cls
      ) as Sensitive<C>;

      instance.#keepSealed(
        storage.sealBytes(bytes, codeUnits, instance.klass, instance.label),
        rendered
      );
      return instance;
    } finally {
      bytes.fill(0);
    }
  }

  static fromOptional<C extends SensitivityClass>(
    value: string | null | undefined,
    klass: C,
    label?: string,
    options?: ClassOptions
  ): Sensitive<C> | null {
    // Checked before the early return, so a misspelled option is refused the
    // first time the code runs, not the first time the value is present.
    if ((options as unknown) !== undefined && (options as unknown) !== null) {
      refuseUnknownOptions(options, resolveBinding(this).binding.fromOptions !== undefined);
    }

    if (value == null || value === '') {
      return null;
    }
    return Reflect.construct(
      Sensitive,
      [value, klass, label, options],
      resolveBinding(this).cls
    ) as Sensitive<C>;
  }
}

// Every value carries this evaluation's brand through its prototype, which is
// where a function of another copy looks for it once its own brand check has
// failed. Not enumerable, so no walker or serializer sees it.
Object.defineProperty(Sensitive.prototype, COPY_KEY, { value: COPY });
