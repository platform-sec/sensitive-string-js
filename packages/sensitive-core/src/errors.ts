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

/**
 * Raised when a `SensitiveString` reaches BSON serialisation unrevealed.
 *
 * BSON honours `toBSON()` on a value and ignores `toJSON()` (measured against
 * `bson` 7.3.2). Without a `toBSON`, an instance handed to any MongoDB write is
 * serialised by its own enumerable properties, which are `klass` and `label`:
 * the document stores `{ klass: 'credential', label: 'token' }` and the value is
 * gone. Nothing throws, nothing logs, and the column looks populated.
 *
 * That is worse than a leak in one specific way, which is why this throws where
 * {@link SensitiveString.toJSON} redacts. A leak is loud once someone reads the
 * log; this is silent until an authentication fails in production, and by then
 * the original value is not recoverable from the document. It is also an
 * authentication bypass on the read side: every classified value serialises to
 * the same husk, so a filter built from one matches a document written from
 * another.
 *
 * `toJSON` must not throw because logging must not throw, and a redacted log
 * line is still useful. `toBSON` is only ever called when a value is about to be
 * persisted or matched, and neither has a useful degraded outcome.
 */
export class SensitiveBsonError extends SensitiveStringError {
  override readonly name = 'SensitiveBsonError';
  override readonly code = 'bson-serialization-refused';

  constructor(klass: string, label: string | undefined) {
    super(
      `A SensitiveString<${label ? `${klass}:${label}` : klass}> reached BSON serialization ` +
        'without being revealed. Storing it would persist { klass, label } and lose the value, ' +
        'and matching on it would match every other value of the same class. Reveal it at the ' +
        'write boundary, or use @platform-sec/sensitive-string-mongoose.'
    );
  }
}

/** Why a renewal was refused. */
export type RenewalRefusal = 'policy' | 'exhausted' | 'no-expiration' | 'derived' | 'capped';

/**
 * Raised when `renew()` cannot extend a deadline.
 */
export class RenewalNotAllowedError extends SensitiveStringError {
  override readonly name = 'RenewalNotAllowedError';
  override readonly code = 'renewal-not-allowed';

  constructor(
    readonly reason: RenewalRefusal,
    readonly label?: string
  ) {
    const reasons: Record<RenewalRefusal, string> = {
      policy: 'renewal is not allowed for this value',
      exhausted: 'the maximum number of renewals has been reached',
      'no-expiration': 'the value has no expiration to renew',
      derived: 'the value is derived from another value, so renew the value it came from',
      capped: 'the lifetime cap leaves no room to extend',
    };

    super(`Cannot renew${label !== undefined ? ` '${label}'` : ''}: ${reasons[reason]}`);
  }
}
