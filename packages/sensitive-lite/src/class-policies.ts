/**
 * A class's policies as a bound class holds them: each copied and frozen, so
 * neither the caller who passed them nor `registerPolicy()` can change them
 * afterwards, and the built-in default for a class the caller gave none. What
 * `createSensitive()` binds, and the base class with no policies given.
 *
 * Also the two things only the package makes for a class, beside its observers
 * and its storage: a live policy source, which `registryPolicies` is, and the
 * reader of `SensitiveString`'s options. Each is minted here, so a class takes
 * one only from the package's own modules.
 */

import { rememberBoundPolicies } from './bound-policies.js';
import { requirePolicyFieldsClaimed, type BoundPolicy, type CompiledKind } from './guard-kind.js';
import type { CompiledObservers } from './observer.js';
import type { StorageHooks } from './storage.js';
import type { RevocationLists } from './revocation-lists.js';
import { defaultPolicyFor, validateRedactFunction } from './default-policies.js';
import type { OptionGuards, PolicySource } from './sensitive-string.js';
import type { SensitiveStringOptions } from './types.js';
import { SENSITIVITY_PRECEDENCE, type SensitivityClass, type SensitivityPolicy } from './types.js';

/** Passed to the two constructors below, so neither runs outside this module. */
const MINT = Symbol('class-policies');

/** Where a live source finds a class's policy, at every read. */
interface LiveSource {
  readonly policyFor: (klass: SensitivityClass) => SensitivityPolicy;
  readonly hasPolicy: (klass: SensitivityClass) => boolean;
  readonly classes: () => SensitivityClass[];
}

let sourceOf: (value: unknown) => LiveSource | undefined;

/**
 * Policies a class reads live rather than copies: a policy registered after a
 * value was built applies to it. The registry's (`registryPolicies`) is the
 * only one, and it is what `SensitiveString` is bound with.
 */
export class LivePolicies {
  readonly #source: LiveSource;

  /** @internal */
  constructor(mint: symbol, source: LiveSource) {
    if (mint !== MINT) {
      throw new TypeError('A live policy source is made by the package');
    }

    this.#source = source;
  }

  static {
    sourceOf = (value) =>
      typeof value === 'object' && value !== null && #source in value ? value.#source : undefined;
  }
}

/**
 * Make a live policy source. For the package's own modules.
 *
 * @internal
 */
export function defineLivePolicies(source: LiveSource): LivePolicies {
  return new LivePolicies(MINT, Object.freeze({ ...source }));
}

let readerOf: (value: unknown) => ((options: SensitiveStringOptions) => OptionGuards) | undefined;

/**
 * The reader of `SensitiveString`'s options (`ttl`, `maxReveals`,
 * `revocationRegistry`, `restrictions`, `destinations`, `releasedBy` and the
 * rest), which makes the package's guards of them. A class bound without it
 * refuses those options.
 */
export class OptionReader {
  readonly #read: (options: SensitiveStringOptions) => OptionGuards;

  /** @internal */
  constructor(mint: symbol, read: (options: SensitiveStringOptions) => OptionGuards) {
    if (mint !== MINT) {
      throw new TypeError('An option reader is made by the package');
    }

    this.#read = read;
  }

  static {
    readerOf = (value) =>
      typeof value === 'object' && value !== null && #read in value ? value.#read : undefined;
  }
}

/**
 * Make an option reader. For the package's own modules.
 *
 * @internal
 */
export function defineOptionReader(
  read: (options: SensitiveStringOptions) => OptionGuards
): OptionReader {
  return new OptionReader(MINT, read);
}

/**
 * The function an option reader holds, or `undefined` for none.
 *
 * @throws TypeError For anything but a reader the package made.
 */
export function compileOptionReader(
  reader: unknown,
  who: string
): ((options: SensitiveStringOptions) => OptionGuards) | undefined {
  if (reader === undefined) {
    return undefined;
  }

  const read = readerOf(reader);

  if (read === undefined) {
    throw new TypeError(
      `${who}: options must be the package's option reader, sensitiveStringOptions`
    );
  }

  return read;
}

/** The policies a class may be given: a record to copy, or a live source. */
export type ClassPolicies =
  Readonly<Partial<Record<SensitivityClass, SensitivityPolicy | BoundPolicy>>> | LivePolicies;

export function bindPolicies(
  given: ClassPolicies,
  kinds: ReadonlyMap<string, CompiledKind>,
  observers: CompiledObservers,
  storage: StorageHooks | undefined,
  fromOptions?: (options: SensitiveStringOptions) => OptionGuards,
  revocations?: RevocationLists
): PolicySource {
  const live = sourceOf(given);

  if (live !== undefined) {
    // Read at every check, so the source decides what a value's policy is at
    // the time it is read. Its policies were validated where they were set.
    return Object.freeze({
      policyFor: live.policyFor,
      hasPolicy: live.hasPolicy,
      classes: live.classes,
      kinds,
      refuseUnknownFields: true,
      storage,
      fromOptions,
      revocations,
      ...observers,
    });
  }

  if (given === null || typeof given !== 'object') {
    throw new TypeError('createSensitive: policies must be an object keyed by sensitivity class');
  }

  const record = given as Readonly<
    Partial<Record<SensitivityClass, SensitivityPolicy | BoundPolicy>>
  >;

  for (const key of Object.keys(record)) {
    if (!(SENSITIVITY_PRECEDENCE as readonly string[]).includes(key)) {
      throw new TypeError(
        `createSensitive: '${key}' is not a sensitivity class; expected ` +
          SENSITIVITY_PRECEDENCE.map((name) => `'${name}'`).join(' or ')
      );
    }
  }

  const policies = new Map<SensitivityClass, SensitivityPolicy>();

  for (const klass of SENSITIVITY_PRECEDENCE) {
    const policy = Object.hasOwn(record, klass) ? record[klass] : defaultPolicyFor(klass);

    if (policy === undefined) {
      continue;
    }

    if (policy.name !== klass) {
      throw new TypeError(
        `createSensitive: the policy under '${klass}' names '${String(policy.name)}'`
      );
    }

    if (Object.hasOwn(record, klass)) {
      validateRedactFunction((value) => policy.redact(value));
      requirePolicyFieldsClaimed(policy, klass, kinds);
    }

    policies.set(klass, freezePolicy(policy));
  }

  rememberBoundPolicies(policies);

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
    fromOptions,
    revocations,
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
