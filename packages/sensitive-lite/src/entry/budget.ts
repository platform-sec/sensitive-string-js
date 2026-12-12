/**
 * `@platform-sec/sensitive-string-lite/budget`: The reveal limits: the guard and its kind, the
 * refusals, and the budget members of `SensitiveString` as functions of a value.
 */

export {
  budgetGuard,
  budgetGuardKind,
  isExhausted,
  revealsRemaining,
  RevealLimitExceededError,
  RevealRateLimitError,
  type RevealLimits,
} from '../reveal-budget.js';
