/**
 * `createSensitive()`: a class of sensitive values bound to a fixed set of
 * policies, with no registry any other module can change.
 *
 * The class it returns is a subclass of the lean base `Sensitive`. Every value
 * constructed with it, or with a subclass of it, reads the policies the factory
 * was given, and keeps reading them: they are copied and frozen here, so neither
 * the caller who passed them nor `registerPolicy()` can change them afterwards.
 * Values the package builds from such a value (derivatives, rebuilt copies, the
 * output of `templateFor`, `wrapFor` and `workerFor` made for the class) are
 * built under it with the base constructor alone.
 *
 * `SensitiveString` is not made here. It is bound the same way, to the live
 * registry, by its own static block, because a class returned from a function
 * cannot be exported as a generic class: its declaration flattens to an object
 * type, and the base's private members refuse to emit at all.
 */

import { compileKinds, type BoundPolicy, type GuardKind } from './guard-kind.js';
import {
  bindPolicies,
  compileOptionReader,
  type LivePolicies,
  type OptionReader,
} from './class-policies.js';
import { registerLibraryFile } from './library-files.js';
import { compileRevocations, type Revocations } from './revocation-lists.js';
import { compileObservers, type ValueObserver } from './observer.js';
import { compileStorage, type ValueStorage } from './storage.js';
import {
  bindClass,
  resolveBinding,
  Sensitive,
  type BoundClass,
  type PolicySource,
} from './sensitive-string.js';
import type { SensitiveStringOptions, SensitivityClass, SensitivityPolicy } from './types.js';

// The bound class's constructor is this file's, so it sits between development
// mode's creation stack and the caller.
registerLibraryFile();

/** What `bindSensitive()` takes, and `createSensitive()` with `extend` beside it. */
export interface BindSensitiveOptions {
  /**
   * A policy per class, copied and frozen. A class with none here gets the
   * built-in default, never whatever the process registry holds. Or
   * `registryPolicies`, to read the registry live, as `SensitiveString` does.
   */
  readonly policies?:
    | Readonly<Partial<Record<SensitivityClass, SensitivityPolicy | BoundPolicy>>>
    | LivePolicies
    | undefined;
  /**
   * The guard kinds the class accepts. A kind shapes every new value's guards
   * of its name, and gives them a wire form; a guard of any other kind refuses
   * `serialize()` and the worker handoff, and a payload field no kind owns
   * refuses `deserialize()`. A field a policy sets must be read by the class or
   * by one of these.
   */
  readonly kinds?: readonly GuardKind[] | undefined;
  /**
   * What hears of the class's values: `devModeObserver`, `redactionValueObserver`
   * and `memoryHygieneObserver`, which `SensitiveString` has all three of. Each
   * is called in the order given, and none is by default, so a value of the
   * class is not recorded by development mode, not reported to
   * `observeRedactions()`, and neither tracked nor frozen by memory hygiene
   * unless its class was given the observer that does it.
   */
  readonly observers?: readonly ValueObserver[] | undefined;
  /**
   * How the class may store a value: `sealedStorage`, which `SensitiveString`
   * has, holds a value as ciphertext when it is constructed with
   * `{ sealed: true }`, or when `setSealing({ sealByDefault: true })` is on and
   * it names no `sealed` option, and makes `fromBuffer()` work. Without it
   * every value is a string, and `{ sealed: true }` and `fromBuffer()` are
   * refused rather than given one.
   */
  readonly storage?: ValueStorage | undefined;
  /**
   * `sensitiveStringOptions`, to read `SensitiveString`'s options (`ttl`,
   * `maxReveals`, `revocationRegistry`, `restrictions`, `destinations`,
   * `releasedBy` and the rest) as the package's guards. Without it the class
   * takes guards through `guards` alone and refuses those options, naming the
   * guard to use instead.
   */
  readonly options?: OptionReader | undefined;
  /**
   * The label and pattern lists the class's values are revoked by, which
   * needs `revocationGuardKind` among the kinds. `processRevocations` are the lists
   * `revokeByLabel()` and `revokeByPattern()` write, which `SensitiveString`
   * has; a `new Revocations()` are the class's own. Without them a value of the
   * class is refused only by `revoke()`, a registry or a payload marked revoked,
   * never by a label.
   */
  readonly revocations?: Revocations | undefined;
}

/**
 * What `createSensitive()` takes.
 *
 * A config held in a variable keeps what the call returns only if its type says
 * whether it has `options: sensitiveStringOptions`. Annotated as
 * `CreateSensitiveOptions`, it could have the reader or not, so the class is
 * typed as one without it and its constructor refuses `ttl` and the rest at
 * compile time, though the class takes them. Write `satisfies
 * CreateSensitiveOptions`, or annotate a config with the reader as
 * `CreateSensitiveWithOptions`.
 *
 * Neither name, used bare, admits an `extend`: an annotation would type the
 * class as the base, with the base's constructor, and a subclass whose own
 * constructor drops the options would then compile `{ ttl }` and lose it. A
 * config with an `extend` is written in the call, or with `satisfies
 * CreateSensitiveOptions<BoundClass>` (`CreateSensitiveWithOptions<BoundClass>`
 * with the reader), which keeps the subclass's own type.
 */
export interface CreateSensitiveOptions<
  R extends BoundClass = never,
  B extends BoundClass = typeof Sensitive,
> extends BindSensitiveOptions {
  /**
   * Receives the bound class and returns a subclass of it, which the factory
   * binds to the same policies and returns instead. How a class adds members,
   * or a constructor of its own: the package never runs that constructor for a
   * value it builds, so it may fix the class or the label. Given
   * `options: sensitiveStringOptions` beside it, the class it receives is typed
   * `SensitiveWithOptions`, so a subclass takes `ttl` and the rest as well.
   */
  readonly extend?: ((base: B) => R) | undefined;
}

/**
 * What `createSensitive()` takes for a class that reads `SensitiveString`'s
 * options, `options: sensitiveStringOptions`: the type to annotate such a
 * config with, so the call still returns a `SensitiveWithOptions`.
 */
export type CreateSensitiveWithOptions<R extends BoundClass = never> = CreateSensitiveOptions<
  R,
  SensitiveWithOptions
> & { readonly options: OptionReader };

/**
 * A class given `options: sensitiveStringOptions`, whose constructor also takes
 * `SensitiveString`'s options (`ttl`, `maxReveals` and the rest), since it reads
 * them as the package's guards. Every other class's constructor takes
 * `SensitiveOptions` alone and refuses those at runtime.
 *
 * A class bound with `bindSensitive()` is typed by its declaration, which a call
 * in its static block cannot change. To give it these options, extend the base
 * under this type, or declare a constructor that takes them as
 * `SensitiveString` does:
 *
 * ```ts
 * class Token<C extends SensitivityClass = SensitivityClass> extends (
 *   Sensitive as SensitiveWithOptions
 * )<C> {
 *   static {
 *     bindSensitive(this, { options: sensitiveStringOptions, kinds: [ttlGuardKind] });
 *   }
 * }
 * ```
 *
 * The type does not bind the reader: a class typed this way without
 * `options: sensitiveStringOptions` in its binding compiles `{ ttl }` and
 * refuses it when constructed.
 */
export type SensitiveWithOptions = typeof Sensitive & {
  new <C extends SensitivityClass = 'sensitive'>(
    value: string,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): Sensitive<C>;
  fromBuffer<C extends SensitivityClass>(
    bytes: Buffer,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): Sensitive<C>;
  fromOptional<C extends SensitivityClass>(
    value: string | null | undefined,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): Sensitive<C> | null;
};

/**
 * Make a class of sensitive values bound to the given policies.
 *
 * @throws TypeError For a policy keyed under a class it does not name, an
 *   unknown class, a policy field no kind reads, two kinds that claim one name or
 *   field, a kind that claims a field the class reads, an observer the package
 *   did not make or one given twice, a storage the package did not make, or an
 *   `extend` that does not return a subclass of its argument.
 * @throws Error For a `redact` that returns the value it was given.
 */
export function createSensitive<R extends BoundClass>(
  options: CreateSensitiveWithOptions<R> & {
    readonly extend: (base: SensitiveWithOptions) => R;
  }
): R;
export function createSensitive<R extends BoundClass>(
  options: CreateSensitiveOptions<R> & { readonly extend: (base: typeof Sensitive) => R }
): R;
export function createSensitive(options: CreateSensitiveWithOptions): SensitiveWithOptions;
export function createSensitive(options?: CreateSensitiveOptions): typeof Sensitive;
export function createSensitive<R extends BoundClass>(
  // `never`: each overload's `extend` takes the class it is typed to receive.
  options: CreateSensitiveOptions<R, never> = {}
): typeof Sensitive | R {
  const binding = compileBinding(options, 'createSensitive');

  // A class expression extending a generic class loses the generic construct
  // signature, so the declared type is restored by hand. It adds no member.
  const Bound = class Sensitive extends SensitiveBase {} as unknown as typeof SensitiveBase;
  bindClass(Bound, binding);

  if (options.extend === undefined) {
    return Bound;
  }

  if (typeof options.extend !== 'function') {
    throw new TypeError('createSensitive: extend must be a function that returns a class');
  }

  const extended: unknown = (options.extend as (base: typeof Sensitive) => unknown)(Bound);

  if (
    typeof extended !== 'function' ||
    !(extended === Bound || (extended.prototype as unknown) instanceof Bound)
  ) {
    throw new TypeError(
      'createSensitive: extend must return the class it was given or a subclass of it'
    );
  }

  if (extended !== Bound) {
    bindClass(extended as R, binding);
  }

  return extended as R;
}

// The base under another name inside this module, so the bound class can be
// named `Sensitive` for stack traces and `inspect` of the class itself.
const SensitiveBase = Sensitive;

function compileBinding(options: BindSensitiveOptions, who: string): PolicySource {
  if (options === null || typeof options !== 'object') {
    throw new TypeError(`${who}: options must be an object`);
  }

  const kinds = compileKinds(options.kinds);

  return bindPolicies(
    options.policies ?? {},
    kinds,
    compileObservers(options.observers, who),
    compileStorage(options.storage, who),
    compileOptionReader(options.options, who),
    compileRevocations(options.revocations, kinds, who)
  );
}

/**
 * Bind a class declared as `class X extends Sensitive`, as `createSensitive()`
 * binds the class it makes, from the class's own static block. For a class
 * whose declaration must stay generic and exported with its types, which a
 * class returned from a function cannot: `SensitiveString` is bound this way.
 *
 * Once per class, and only a class whose nearest bound ancestor is `Sensitive`
 * itself: a subclass of a class bound already takes that class's binding and
 * cannot be given another, so a value that is an instance of a bound class
 * always reads that class's policies, observers and storage.
 *
 * @example
 * ```ts
 * class Token<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
 *   static {
 *     bindSensitive(this, { kinds: [ttlGuardKind], observers: [devModeObserver] });
 *   }
 * }
 * ```
 *
 * @throws TypeError For a class that does not extend `Sensitive`, one bound
 *   already or below a bound class, and for every option `createSensitive()`
 *   refuses.
 * @throws Error For a `redact` that returns the value it was given.
 */
export function bindSensitive(cls: BoundClass, options: BindSensitiveOptions = {}): void {
  if (typeof cls !== 'function' || !(cls.prototype instanceof SensitiveBase)) {
    throw new TypeError('bindSensitive: the class must extend Sensitive');
  }

  if (resolveBinding(cls).cls !== SensitiveBase) {
    throw new TypeError(
      `bindSensitive: ${cls.name || 'the class'} is bound already, or extends a class that is`
    );
  }

  bindClass(cls, compileBinding(options, 'bindSensitive'));
}
