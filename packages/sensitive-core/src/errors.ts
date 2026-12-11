import type { GuardSlot } from './guard.js';

/**
 * The base every refusal this library raises extends.
 *
 * A caller wants one of two things from an error: to catch one specific
 * failure, or to catch any refusal from this library without enumerating
 * them. A class per failure serves the first, and this base serves the second.
 * `code` is the flat form of the same information, for a log line or a metric
 * that wants a string rather than a prototype chain.
 *
 * A refused operation is what belongs here: an expired value read, a renewal
 * denied, a payload that cannot cross a thread. A failed assertion from
 * `sensitive-testing` does not, and stays outside the hierarchy on purpose: a
 * handler written to swallow refusals must never swallow a leak assertion.
 */
export abstract class SensitiveStringError extends Error {
  /**
   * Stable, greppable discriminator for this kind of refusal.
   *
   * Safe to log: it names the condition and never carries a value.
   */
  abstract readonly code: string;
}

/**
 * A guard's refusal to let a value be read: the value is revoked, expired, in
 * the wrong place, bound for the wrong destination, unreleased, or out of
 * budget.
 *
 * `slot` says which of the gate's checks refused, so a caller can branch on the
 * kind of refusal without naming every class, including a guard's from another
 * package. The refusals the package raises today keep their own classes, names,
 * codes and fields under this one.
 */
export abstract class GuardRefusal extends SensitiveStringError {
  /** The slot of the gate whose guard refused. */
  abstract readonly slot: GuardSlot;
}

/**
 * Raised when an operation needs the raw value of a cleared instance.
 *
 * Distinguished from `ExpiredSensitiveValueError` so a caller can tell a value
 * that lapsed from one this process destroyed: the first may be worth fetching
 * again, the second means the code holds a reference it was done with.
 */
export class ClearedSensitiveValueError extends SensitiveStringError {
  override readonly name = 'ClearedSensitiveValueError';
  override readonly code = 'cleared-value';

  constructor(
    readonly clearedAt: Date,
    readonly attemptedAt: Date,
    readonly label?: string
  ) {
    super(
      `Sensitive value${label !== undefined ? ` '${label}'` : ''} was cleared at ` +
        clearedAt.toISOString()
    );
  }

  /** Milliseconds between the clear and the attempted access. */
  get clearedFor(): number {
    return this.attemptedAt.getTime() - this.clearedAt.getTime();
  }
}
