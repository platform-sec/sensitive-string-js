import type { SensitivityClass, SensitivityPolicy } from './types.js';
import { getGlobalSingleton } from './global-state.js';
import { DEFAULT_POLICIES, validateRedactFunction } from './default-policies.js';
import { defineLivePolicies, type LivePolicies } from './class-policies.js';
import { ownedField } from './own-property.js';

export {
  defaultCombineClasses,
  defaultPolicyFor,
  validateRedactFunction,
} from './default-policies.js';

/**
 * Internal registry of sensitivity policies.
 *
 * The Symbol.for()-backed singleton keeps policy changes visible when an
 * application loads multiple physical copies of core.
 */
const policyRegistry = getGlobalSingleton(
  'policy-registry',
  () => new Map(DEFAULT_POLICIES.map((policy) => [policy.name, policy]))
);

/**
 * How many times the registry has changed.
 *
 * A cache over the registry cannot be keyed on the set of class *names*: an
 * `overwrite` re-registration replaces a policy's `redact` while leaving the
 * name set identical, so anything memoized against the names keeps answering
 * from the previous policy. This counter moves on every mutation, including
 * that one, which is what {@link redactionMatchers} keys its memo on.
 *
 * A singleton for the same reason the registry is one: two physical copies of
 * core share the registry, so they must share its version too.
 */
const registryVersion = getGlobalSingleton('policy-registry-version', () => ({ value: 0 }));

/** The registry's current version. Increments on every registration and reset. */
export function policyRegistryVersion(): number {
  return registryVersion.value;
}

/**
 * Options for registering a policy.
 */
export interface RegisterPolicyOptions {
  /** Allow overwriting an existing policy */
  overwrite?: boolean;
  /**
   * Skip validation of the redact function.
   * ⚠️ DANGEROUS - only use for testing malicious policy behavior.
   */
  skipRedactValidation?: boolean;
}

/**
 * Register a custom sensitivity policy.
 *
 * @throws Error if policy already exists and overwrite is not set
 * @throws Error if redact function does not actually redact values
 */
export function registerPolicy(policy: SensitivityPolicy, opts: RegisterPolicyOptions = {}): void {
  // Both are permissions, so a field only `Object.prototype` has is absent: a
  // polluted prototype must not turn a refused overwrite or a leaking `redact`
  // into an accepted one for every caller at once.
  if (policyRegistry.has(policy.name) && !ownedField(opts, 'overwrite')) {
    throw new Error(
      `Policy '${policy.name}' already registered. Use { overwrite: true } to replace.`
    );
  }

  // Validate the redact function unless explicitly skipped
  if (!ownedField(opts, 'skipRedactValidation')) {
    validateRedactFunction((value) => policy.redact(value));
  }

  policyRegistry.set(policy.name, policy);
  registryVersion.value += 1;
}

/**
 * Get the policy for a sensitivity class.
 *
 * @throws Error if no policy is registered for the class
 */
export function getPolicy(name: SensitivityClass): SensitivityPolicy {
  const policy = policyRegistry.get(name);
  if (!policy) {
    throw new Error(`No policy registered for sensitivity class '${name}'`);
  }
  return policy;
}

/**
 * Get the default policy (for 'sensitive' class).
 */
export function getDefaultPolicy(): SensitivityPolicy {
  return getPolicy('sensitive');
}

/**
 * Check if a policy is registered for a sensitivity class.
 */
export function hasPolicy(name: SensitivityClass): boolean {
  return policyRegistry.has(name);
}

/**
 * Get all registered sensitivity classes.
 */
export function getRegisteredClasses(): SensitivityClass[] {
  return Array.from(policyRegistry.keys());
}

/**
 * Reset policies to defaults.
 * Test-only, and exported from the `/testing` subpath alone.
 */
export function resetPolicies(): void {
  policyRegistry.clear();
  for (const policy of DEFAULT_POLICIES) {
    policyRegistry.set(policy.name, policy);
  }
  registryVersion.value += 1;
}

/**
 * The registry as a class's policies: read live, so a policy registered after a
 * value was built applies to it. What `SensitiveString` is bound with; a class
 * from `createSensitive({ policies: registryPolicies })` reads the registry the
 * same way.
 */
export const registryPolicies: LivePolicies = defineLivePolicies({
  policyFor: getPolicy,
  hasPolicy,
  classes: getRegisteredClasses,
});
