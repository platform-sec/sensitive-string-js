/**
 * `@platform-sec/sensitive-string-lite/environment`: Environment and region restrictions: the
 * guard and its kind, and the process's declaration of where it runs.
 */

export {
  environmentGuard,
  environmentGuardKind,
  setEnvironmentInfo,
  getEnvironmentInfo,
  lockEnvironmentInfo,
  isEnvironmentLocked,
  resetEnvironmentInfo,
  EnvironmentRestrictedError,
  EnvironmentLockedError,
  UnserializableRestrictionError,
  type RestrictionKind,
} from '../environment.js';
