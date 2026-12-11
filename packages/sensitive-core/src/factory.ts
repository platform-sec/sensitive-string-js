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

import {
  compileKinds,
  requirePolicyFieldsClaimed,
  type BoundPolicy,
  type CompiledKind,
  type GuardKind,
} from './guard-kind.js';
import { registerLibraryFile } from './library-files.js';
import { compileObservers, type CompiledObservers, type ValueObserver } from './observer.js';
import { compileStorage, type StorageHooks, type ValueStorage } from './storage.js';
import { defaultPolicyFor, validateRedactFunction } from './policy.js';
import { bindClass, Sensitive, type BoundClass, type PolicySource } from './sensitive-string.js';
import { SENSITIVITY_PRECEDENCE, type SensitivityClass, type SensitivityPolicy } from './types.js';

// The bound class's constructor is this file's, so it sits between development
// mode's creation stack and the caller.
registerLibraryFile();

/** What `createSensitive()` takes. */
export interface CreateSensitiveOptions<R extends BoundClass = typeof Sensitive> {
  /**
   * A policy per class. A class with none here gets the built-in default, never
   * whatever the process registry holds.
   */
  readonly policies?: Readonly<Partial<Record<SensitivityClass, SensitivityPolicy | BoundPolicy>>>;
  /**
   * The guard kinds the class accepts. A kind shapes every new value's guards
   * of its name, and gives them a wire form; a guard of any other kind refuses
   * `serialize()` and the worker handoff, and a payload field no kind owns
   * refuses `deserialize()`. A field a policy sets must be read by the class or
   * by one of these.
   */
  readonly kinds?: readonly GuardKind[];
  /**
   * What hears of the class's values: `devModeObserver`, `redactionObserver`
   * and `memoryHygieneObserver`, which `SensitiveString` has all three of. Each
   * is called in the order given, and none is by default, so a value of the
   * class is not recorded by development mode, not reported to
   * `observeRedactions()`, and neither tracked nor frozen by memory hygiene
   * unless its class was given the observer that does it.
   */
  readonly observers?: readonly ValueObserver[];
  /**
   * How the class may store a value: `sealedStorage`, which `SensitiveString`
   * has, holds a value as ciphertext when it is constructed with
   * `{ sealed: true }`, or when `setSealing({ sealByDefault: true })` is on and
   * it names no `sealed` option, and makes `fromBuffer()` work. Without it
   * every value is a string, and `{ sealed: true }` and `fromBuffer()` are
   * refused rather than given one.
   */
  readonly storage?: ValueStorage;
  /**
   * Receives the bound class and returns a subclass of it, which the factory
   * binds to the same policies and returns instead. How a class adds members,
   * or a constructor of its own: the package never runs that constructor for a
   * value it builds, so it may fix the class or the label.
   */
  readonly extend?: (base: typeof Sensitive) => R;
}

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
export function createSensitive(options?: CreateSensitiveOptions): typeof Sensitive;
export function createSensitive<R extends BoundClass>(
  options: CreateSensitiveOptions<R> & { readonly extend: (base: typeof Sensitive) => R }
): R;
export function createSensitive<R extends BoundClass>(
  options: CreateSensitiveOptions<R> = {}
): typeof Sensitive | R {
  const binding = freezePolicies(
    options.policies ?? {},
    compileKinds(options.kinds),
    compileObservers(options.observers, 'createSensitive'),
    compileStorage(options.storage, 'createSensitive')
  );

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

  const extended: unknown = options.extend(Bound);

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

function freezePolicies(
  given: Readonly<Partial<Record<SensitivityClass, SensitivityPolicy | BoundPolicy>>>,
  kinds: ReadonlyMap<string, CompiledKind>,
  observers: CompiledObservers,
  storage: StorageHooks | undefined
): PolicySource {
  if (given === null || typeof given !== 'object') {
    throw new TypeError('createSensitive: policies must be an object keyed by sensitivity class');
  }

  for (const key of Object.keys(given)) {
    if (!(SENSITIVITY_PRECEDENCE as readonly string[]).includes(key)) {
      throw new TypeError(
        `createSensitive: '${key}' is not a sensitivity class; expected ` +
          SENSITIVITY_PRECEDENCE.map((name) => `'${name}'`).join(' or ')
      );
    }
  }

  const policies = new Map<SensitivityClass, SensitivityPolicy>();

  for (const klass of SENSITIVITY_PRECEDENCE) {
    const policy = Object.hasOwn(given, klass) ? given[klass] : defaultPolicyFor(klass);

    if (policy === undefined) {
      continue;
    }

    if (policy.name !== klass) {
      throw new TypeError(
        `createSensitive: the policy under '${klass}' names '${String(policy.name)}'`
      );
    }

    if (Object.hasOwn(given, klass)) {
      validateRedactFunction((value) => policy.redact(value));
      requirePolicyFieldsClaimed(policy, klass, kinds);
    }

    policies.set(klass, freezePolicy(policy));
  }

  return Object.freeze({
    policyFor(klass: SensitivityClass): SensitivityPolicy {
      const policy = policies.get(klass);

      if (policy === undefined) {
        throw new Error(`No policy registered for sensitivity class '${klass}'`);
      }

      return policy;
    },
    hasPolicy: (klass: SensitivityClass) => policies.has(klass),
    classes: () => [...policies.keys()],
    kinds,
    refuseUnknownFields: true,
    storage,
    ...observers,
  });
}

/**
 * A frozen copy, with its one nested object copied and frozen too, so nothing
 * the caller still holds reaches the copy.
 */
function freezePolicy(policy: SensitivityPolicy): SensitivityPolicy {
  const copy: SensitivityPolicy = { ...policy };

  if (policy.advisory !== undefined) {
    copy.advisory = Object.freeze({ ...policy.advisory });
  }

  if (policy.markerPattern !== undefined) {
    // A RegExp carries `lastIndex`, which a global pattern moves on every use.
    // A fresh copy per factory keeps one caller's matching from moving another's.
    Object.defineProperty(copy, 'markerPattern', {
      value: new RegExp(policy.markerPattern.source, policy.markerPattern.flags),
      enumerable: true,
    });
  }

  return Object.freeze(copy);
}
