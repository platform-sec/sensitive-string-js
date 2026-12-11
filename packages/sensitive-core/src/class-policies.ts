/**
 * A class's policies as a bound class holds them: each copied and frozen, so
 * neither the caller who passed them nor `registerPolicy()` can change them
 * afterwards, and the built-in default for a class the caller gave none. What
 * `createSensitive()` binds, and the base class with no policies given.
 */

import { requirePolicyFieldsClaimed, type BoundPolicy, type CompiledKind } from './guard-kind.js';
import type { CompiledObservers } from './observer.js';
import type { StorageHooks } from './storage.js';
import { defaultPolicyFor, validateRedactFunction } from './default-policies.js';
import type { PolicySource } from './sensitive-string.js';
import { SENSITIVITY_PRECEDENCE, type SensitivityClass, type SensitivityPolicy } from './types.js';

export function bindPolicies(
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
    fromOptions: undefined,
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
