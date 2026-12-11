/**
 * `@platform-sec/sensitive-string-lite/revocation`: Revocation: the guard and its kind, the
 * process-global label and pattern lists, a registry, and the revocation members of
 * `SensitiveString` as functions of a value.
 */

export {
  revocationGuard,
  revocationKind,
  RevokedSensitiveValueError,
  RevocationList,
  revokeByLabel,
  revokeByPattern,
  pruneRevocations,
  revocationCount,
  revoke,
  isRevoked,
  revocationReason,
  revokedAt,
  type RevocationRecord,
} from '../revocation.js';
