/**
 * `@platform-sec/sensitive-string-lite/registry`: The process-wide policy registry, and the live
 * policy source a class reads it through.
 */

export {
  registerPolicy,
  getPolicy,
  getDefaultPolicy,
  hasPolicy,
  getRegisteredClasses,
  policyRegistryVersion,
  registryPolicies,
  type RegisterPolicyOptions,
} from '../policy.js';
