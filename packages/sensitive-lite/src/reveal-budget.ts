import type { SensitiveStringOptions, SensitivityClass } from './types.js';
import { GuardRefusal } from './errors.js';
import {
  builtinHooksFor,
  guardKind,
  defineBuiltinGuard,
  type BuiltinContext,
  type GroupCheck,
  type Guard,
  type GuardAccess,
  type GuardHooks,
  type GuardSpec,
  defineInspectMarker,
} from './guard.js';
import { defineBuiltinKind, type GuardKind, keepSpecs } from './guard-kind.js';
// A cycle, read only at call time: the class imports this module for the
// budget's guard, and this module reads a value's guards through the class.
import { builtinHooksOf, type Sensitive } from './sensitive-string.js';

/**
 * Describe a rejected option without disclosing it.
 */
function describeType(value: unknown): string {
  return value === null ? 'null' : typeof value;
}

/**
 * Raised when a value has been exposed as many times as it is allowed to be.
 *
 * The condition is permanent: nothing resets the count, so a caller that sees
 * this fetches a fresh secret rather than retrying.
 */
export class RevealLimitExceededError extends GuardRefusal {
  override readonly name = 'RevealLimitExceededError';
  override readonly slot = 'budget' as const;
  override readonly code = 'reveal-limit-exceeded';

  constructor(
    /** The lifetime limit that was reached. */
    readonly limit: number,
    /** Which attempt this was, counting from one. Always greater than `limit`. */
    readonly attempts: number,
    readonly label?: string
  ) {
    super(
      `Sensitive value${label !== undefined ? ` '${label}'` : ''} has been revealed ` +
        `${limit} time${limit === 1 ? '' : 's'}, which is its limit`
    );
  }
}

/**
 * Raised when a value has been exposed too often within its window.
 *
 * The condition is temporary, and `retryAfter` says how temporary, so a caller
 * that means to continue can back off rather than fetch a new secret.
 */
export class RevealRateLimitError extends GuardRefusal {
  override readonly name = 'RevealRateLimitError';
  override readonly slot = 'budget' as const;
  override readonly code = 'reveal-rate-limited';

  constructor(
    /** Milliseconds until the window has room again. Always positive. */
    readonly retryAfter: number,
    /** The number of reveals the window allows. */
    readonly windowLimit: number,
    readonly label?: string
  ) {
    super(
      `Sensitive value${label !== undefined ? ` '${label}'` : ''} exceeded its rate limit of ` +
        `${windowLimit} reveal${windowLimit === 1 ? '' : 's'}; retry in ${retryAfter}ms`
    );
  }
}

/**
 * The sliding window, when one is configured.
 *
 * `times` holds the charge times still inside the window, oldest at `head`.
 * Entries ahead of `head` are dead and are dropped in place, which keeps the
 * common case free of allocation; the array is compacted once its dead prefix
 * is at least as large as what remains, so it holds at most twice the limit
 * however long the value lives and however much traffic passes through it.
 */
export interface RevealRate {
  readonly window: number;
  readonly limit: number;
  readonly times: number[];
  head: number;
}

/**
 * The limits on how often a value may be exposed.
 *
 * Shared by reference between a value and everything derived from it, so a
 * substring of a single-use token spends the same budget the token has. A value
 * with neither limit has no budget object at all, which is what keeps the gate
 * free for the values that configure nothing.
 */
export interface RevealBudget {
  /** Lifetime limit, or `undefined` when the number of reveals is unbounded. */
  readonly maxReveals: number | undefined;
  /** Sliding window, or `undefined` when there is no rate limit. */
  readonly rate: RevealRate | undefined;
}

/**
 * The part of a value's shared state this module reads and writes.
 *
 * Every value counts its reveals, whether or not it limits them, so
 * `revealCount` answers honestly for a value that was constructed with no
 * options at all.
 */
export interface RevealCounted {
  reveals: number;
  readonly budget: RevealBudget | undefined;
}

/** A state that carries limits, which is the only kind the check walks. */
export interface RevealConstrained extends RevealCounted {
  readonly budget: RevealBudget;
}

/**
 * Validate a lifetime limit.
 *
 * Zero is a valid limit and means the value may never be exposed, which is the
 * most conservative budget a caller can ask for. Testing the option for
 * truthiness would turn it into no limit at all.
 */
function requireMaxReveals(value: unknown): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'number') {
    throw new TypeError(
      `SensitiveString: maxReveals must be a number, received ${describeType(value)}`
    );
  }

  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError('SensitiveString: maxReveals must be a non-negative integer');
  }

  return value;
}

/**
 * Validate the window length.
 *
 * Zero is rejected rather than read as "already elapsed". A zero-length window
 * holds no timestamps and so can never be full, which is the least restrictive
 * reading of the most restrictive-looking configuration. `ttl: 0` accepts zero
 * for the opposite reason: there, zero denies everything.
 */
function requireWindow(value: unknown): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'number') {
    throw new TypeError(
      `SensitiveString: revealWindow must be a number of milliseconds, received ${describeType(value)}`
    );
  }

  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError('SensitiveString: revealWindow must be a positive, finite number');
  }

  return value;
}

/**
 * Validate the per-window limit.
 *
 * One is the floor. A window that admits nothing describes a value that can
 * never be exposed, which `maxReveals: 0` says plainly, and it would raise a
 * rate-limit error whose `retryAfter` no waiting could satisfy.
 */
function requireWindowLimit(value: unknown): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'number') {
    throw new TypeError(
      `SensitiveString: maxRevealsPerWindow must be a number, received ${describeType(value)}`
    );
  }

  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(
      'SensitiveString: maxRevealsPerWindow must be a positive integer; ' +
        'use maxReveals: 0 for a value that may never be revealed'
    );
  }

  return value;
}

/**
 * Build the reveal budget for a newly constructed value, or `undefined` when it
 * has no limits.
 *
 * @throws TypeError If an option has the wrong type.
 * @throws RangeError If a limit is out of range.
 * @throws Error If only one half of the rate limit is given.
 */
export function planRevealBudget(
  options: SensitiveStringOptions | undefined
): RevealBudget | undefined {
  const maxReveals = requireMaxReveals(options?.maxReveals);
  const window = requireWindow(options?.revealWindow);
  const limit = requireWindowLimit(options?.maxRevealsPerWindow);

  // Either option alone configures no rate limit whatsoever, which is the
  // opposite of what somebody writing one of them meant.
  if ((window === undefined) !== (limit === undefined)) {
    throw new Error(
      'SensitiveString: revealWindow and maxRevealsPerWindow must be given together; ' +
        'one without the other is no rate limit at all'
    );
  }

  if (maxReveals === undefined && window === undefined) {
    return undefined;
  }

  return {
    maxReveals,
    rate:
      window === undefined || limit === undefined
        ? undefined
        : { window, limit, times: [], head: 0 },
  };
}

/**
 * Drop the charges that have left the window and report how many remain.
 */
function prune(rate: RevealRate, now: number): number {
  const { times } = rate;
  const cutoff = now - rate.window;
  let head = rate.head;

  // A charge at exactly the cutoff has left the window, matching expiry, where
  // a value is not usable at its own deadline.
  for (; head < times.length; head++) {
    const at = times[head];

    if (at === undefined || at > cutoff) {
      break;
    }
  }

  // Compacting when the dead prefix has grown to match what remains copies each
  // entry a constant number of times and bounds the array at twice the limit.
  if (head > 0 && head >= times.length - head) {
    times.splice(0, head);
    head = 0;
  }

  rate.head = head;
  return times.length - head;
}

/**
 * Decide whether every budget admits one more reveal, without charging any.
 *
 * Separating the decision from the charge is what lets the gate refuse before
 * it authorizes and audits, so a refusal is not recorded as a reveal, and lets
 * an audit hook that throws stop a reveal before it is counted.
 *
 * Every budget is checked before any is charged, so a derivative of two values
 * cannot spend one parent's budget on a read the other refused.
 *
 * @throws RevealLimitExceededError If a lifetime limit has been reached.
 * @throws RevealRateLimitError If a window is full.
 */
export function checkRevealBudget(
  states: readonly RevealConstrained[],
  label: string | undefined
): void {
  // The lifetime limit first. A value that is both exhausted and rate limited
  // should report the condition that waiting will not clear.
  for (const state of states) {
    const { maxReveals } = state.budget;

    if (maxReveals !== undefined && state.reveals >= maxReveals) {
      throw new RevealLimitExceededError(maxReveals, state.reveals + 1, label);
    }
  }

  let now = -1;
  let retryAfter = 0;
  let windowLimit = 0;

  for (const state of states) {
    const { rate } = state.budget;

    if (rate === undefined) {
      continue;
    }

    // Read at most once, and only when a window can actually refuse.
    if (now < 0) {
      now = Date.now();
    }

    if (prune(rate, now) < rate.limit) {
      continue;
    }

    // The oldest live charge is the one whose departure makes room. It is still
    // inside the window, so the wait is positive.
    const oldest = rate.times[rate.head] ?? now;
    const wait = oldest + rate.window - now;

    // The longest wait among the windows that refused, so a caller that honors
    // it is not refused again by a second window on the next attempt.
    if (wait > retryAfter) {
      retryAfter = wait;
      windowLimit = rate.limit;
    }
  }

  if (retryAfter > 0) {
    throw new RevealRateLimitError(retryAfter, windowLimit, label);
  }
}

/**
 * Charge one reveal against every state a value reads.
 *
 * Called only once {@link checkRevealBudget} has admitted the read and the
 * policy and audit hooks have let it through, so the count is of reveals that
 * reached the caller rather than of attempts.
 *
 * The window records this instant rather than the one the check read, because
 * the two are separated by however long a caller's audit hook takes. Dating a
 * charge from the check would let an audit hook slower than the window push
 * every entry out of it as it was written.
 */
export function chargeReveal(states: readonly RevealCounted[]): void {
  let now = -1;

  for (const state of states) {
    state.reveals++;

    const rate = state.budget?.rate;

    if (rate !== undefined) {
      // Read at most once, and only for a value that has a window.
      if (now < 0) {
        now = Date.now();
      }

      rate.times.push(now);
    }
  }
}

/**
 * {@link chargeReveal} for one state, which is what each budget guard's
 * `commit()` charges: its own, with no array built per reveal.
 */
function chargeOne(state: RevealCounted): void {
  state.reveals++;

  const rate = state.budget?.rate;

  if (rate !== undefined) {
    rate.times.push(Date.now());
  }
}

/**
 * Whether any of these states has spent its lifetime limit.
 */
export function isBudgetExhausted(states: readonly RevealConstrained[]): boolean {
  for (const state of states) {
    const { maxReveals } = state.budget;

    if (maxReveals !== undefined && state.reveals >= maxReveals) {
      return true;
    }
  }

  return false;
}

/**
 * The smallest number of reveals any of these states still allows, or
 * `undefined` when none of them limits the total.
 */
export function fewestRemaining(states: readonly RevealConstrained[]): number | undefined {
  let fewest: number | undefined;

  for (const state of states) {
    const { maxReveals } = state.budget;

    if (maxReveals === undefined) {
      continue;
    }

    const remaining = Math.max(0, maxReveals - state.reveals);

    if (fewest === undefined || remaining < fewest) {
      fewest = remaining;
    }
  }

  return fewest;
}

/**
 * The construction options, among these states, that describe a limit no
 * other isolate can share.
 *
 * A budget is a counter held by reference between a value and everything
 * derived from it. A thread or a child process is a different isolate, so
 * there is no reference to hand it, and the wire format resets counters for
 * the same reason. A handoff would therefore give the far side a fresh budget,
 * which turns a three-reveal limit into three per thread. `toWorkerPayload()`
 * asks this before reading anything and refuses a value that answers.
 *
 * Named by option rather than by state so the message tells the caller what
 * they wrote. The two halves of a rate limit are reported together, because
 * they are given together.
 */
export function unshareableBudgetOptions(
  states: readonly RevealConstrained[]
): readonly (keyof SensitiveStringOptions)[] {
  const names: (keyof SensitiveStringOptions)[] = [];

  for (const state of states) {
    const { maxReveals, rate } = state.budget;

    if (maxReveals !== undefined && !names.includes('maxReveals')) {
      names.push('maxReveals');
    }

    if (rate !== undefined && !names.includes('revealWindow')) {
      names.push('revealWindow', 'maxRevealsPerWindow');
    }
  }

  return names;
}

/** The limits a budget guard was made with, as the constructor options name them. */
export type RevealLimits = Pick<
  SensitiveStringOptions,
  'maxReveals' | 'revealWindow' | 'maxRevealsPerWindow'
>;

/**
 * A budget guard's hooks, which are its count and limits too, so the group
 * check and the members read them without an array built per read.
 */
interface BudgetHooks extends GuardHooks, RevealConstrained {}

/**
 * The spec of the guard a value built with `maxReveals`, or with `revealWindow`
 * and `maxRevealsPerWindow`, gets. It refuses an exposing read once a limit is
 * reached and charges every exposing read that reached the caller, after the
 * policy and the audit hook. A comparison is neither refused nor charged, and a
 * renewal passes: neither discloses the value.
 *
 * Each value built from the spec gets its own count and its own rate window.
 * A value derived from it shares the guard, so a budget spent through a
 * substring is spent for the source.
 *
 * @throws TypeError If a limit has the wrong type, or none is given.
 * @throws RangeError If a limit is out of range.
 * @throws Error If only one half of the rate limit is given.
 */
export function budgetGuard(limits: RevealLimits): GuardSpec {
  const budget = planRevealBudget(limits);

  if (budget === undefined) {
    throw new TypeError(
      'budgetGuard: expected maxReveals, or revealWindow with maxRevealsPerWindow'
    );
  }

  return guardFor(budget);
}

/**
 * One value's budget guard's hooks. A budget with no rate limit is read-only
 * all the way down, so every value built from the spec shares it; a rate
 * window is written on every charge, so each value gets its own.
 */
function createBudget(_handle: Guard, _context: BuiltinContext, budget: RevealBudget): BudgetHooks {
  return {
    reveals: 0,
    budget:
      budget.rate === undefined
        ? budget
        : {
            maxReveals: budget.maxReveals,
            rate: { window: budget.rate.window, limit: budget.rate.limit, times: [], head: 0 },
          },
    check: neverCalled,
    commit: chargeExposure,
  };
}

// Never called: the first budget guard of a value carries the group check,
// which decides for all of them, and the rest carry none.
function neverCalled(): void {}

/** `commit` of every budget guard's hooks, called as their method. */
function chargeExposure(this: BudgetHooks, access: GuardAccess): void {
  if (access === 'expose') {
    chargeOne(this);
  }
}

/**
 * All of a value's budgets at once, as the inline check did: a spent lifetime
 * limit anywhere is reported ahead of any rate limit, and a rate limit with the
 * longest wait of all of them.
 */
const checkBudgets: GroupCheck = (hooks, access, _ctx, label) => {
  if (access === 'expose') {
    if (Array.isArray(hooks)) {
      checkRevealBudget(hooks as readonly BudgetHooks[], label);
    } else {
      checkOneBudget(hooks as BudgetHooks, label);
    }
  }
};

/** {@link checkRevealBudget} for a value's one budget, without the array. */
function checkOneBudget(state: RevealConstrained, label: string | undefined): void {
  const { maxReveals, rate } = state.budget;

  if (maxReveals !== undefined && state.reveals >= maxReveals) {
    throw new RevealLimitExceededError(maxReveals, state.reveals + 1, label);
  }

  if (rate === undefined) {
    return;
  }

  const now = Date.now();

  if (prune(rate, now) < rate.limit) {
    return;
  }

  const oldest = rate.times[rate.head] ?? now;
  const wait = oldest + rate.window - now;

  if (wait > 0) {
    throw new RevealRateLimitError(wait, rate.limit, label);
  }
}

/** The spec for limits already read and checked. */
function guardFor(budget: RevealBudget): GuardSpec {
  return defineBuiltinGuard('budget', 'budget', createBudget, checkBudgets, budget);
}

/**
 * The guard spec today's `maxReveals`, `revealWindow` and
 * `maxRevealsPerWindow` options stand for, if any is set.
 *
 * @throws TypeError If a limit has the wrong type.
 * @throws RangeError If a limit is out of range.
 * @throws Error If only one half of the rate limit is given.
 */
export function budgetSpec(options: SensitiveStringOptions): GuardSpec | undefined {
  // Read once: a getter on the options must not be able to report one limit to
  // the check and another to the guard.
  const budget = planRevealBudget(options);
  return budget === undefined ? undefined : guardFor(budget);
}

/**
 * The budget kind. A count lives in this process, and a payload that carried
 * one would give the receiver a fresh budget, so the kind drops the budget from
 * `serialize()`, as the class always has, and refuses a worker handoff, which
 * the handoff reports by the options' names.
 */
export const budgetGuardKind: GuardKind = defineBuiltinKind({
  kind: 'budget',
  fields: [],
  policyFields: [],
  shape: keepSpecs,
  encode: (_guards, to) => (to === 'serialize' ? 'drop' : 'refuse'),
  decode: () => [],
});

defineInspectMarker('budget', (hooks) =>
  isBudgetExhausted([hooks as BudgetHooks]) ? ' EXHAUSTED' : undefined
);

/** The cells of the budget guards among these handles. */
export function cellsOf(guards: readonly Guard[]): RevealConstrained[] {
  const found: RevealConstrained[] = [];

  for (const guard of guards) {
    // Only the package's guards can be of this kind; `defineGuard()` refuses it.
    if (guardKind(guard) === 'budget') {
      const hooks = builtinHooksFor(guard) as BudgetHooks | undefined;

      if (hooks !== undefined) {
        found.push(hooks);
      }
    }
  }

  return found;
}

function cellsOfValue(value: Sensitive<SensitivityClass>): RevealConstrained[] {
  return builtinHooksOf(value, 'budget', false) as BudgetHooks[];
}

/**
 * Exposures still allowed before a lifetime limit is reached, or `undefined`
 * when the value sets none. A derived value reports the smallest remaining
 * budget among the values it was built from, which is the one that will refuse
 * first.
 */
export function revealsRemaining(value: Sensitive<SensitivityClass>): number | undefined {
  return fewestRemaining(cellsOfValue(value));
}

/**
 * Whether a lifetime limit has been reached, so no further exposure is
 * possible. Permanent: nothing resets a reveal count. A rate limit does not
 * make a value exhausted, because waiting clears it.
 */
export function isExhausted(value: Sensitive<SensitivityClass>): boolean {
  return isBudgetExhausted(cellsOfValue(value));
}
