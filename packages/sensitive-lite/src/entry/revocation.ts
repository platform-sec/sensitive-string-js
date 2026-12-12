/**
 * `@platform-sec/sensitive-string-lite/revocation`: Revocation: the guard and its kind,
 * label and pattern lists for a class (`Revocations`) and the process-global ones, a
 * registry, and the revocation members of `SensitiveString` as functions of a value.
 */

export {
  revocationGuard,
  revocationGuardKind,
  RevokedSensitiveValueError,
  RevocationList,
  Revocations,
  processRevocations,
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
