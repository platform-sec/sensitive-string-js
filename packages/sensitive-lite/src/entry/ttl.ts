/**
 * `@platform-sec/sensitive-string-lite/ttl`: The expiry: the guard and its kind, the refusal, and
 * the expiry members of `SensitiveString` as functions of a value.
 */

export {
  ttlGuard,
  ttlGuardKind,
  ExpiredSensitiveValueError,
  expiresAt,
  isExpired,
  ttlRemaining,
  isRenewable,
  renewalCount,
  renew,
  type DeadlineRenewal,
  type ExpiryOptions,
} from '../ttl.js';
export { RenewalNotAllowedError, type RenewalRefusal } from '../errors.js';
