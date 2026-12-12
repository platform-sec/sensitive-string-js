import type {
  RenewalOptions,
  RenewAuditDetails,
  RevealContext,
  SensitivityClass,
  SensitivityPolicy,
  SensitiveStringOptions,
} from './types.js';
import { GuardRefusal, RenewalNotAllowedError } from './errors.js';
import { ownedField } from './own-property.js';
import {
  builtinHooksFor,
  guardKind,
  defineBuiltinGuard,
  type BuiltinContext,
  type GroupCheck,
  type Guard,
  type GuardHooks,
  type GuardSpec,
  type RenewalPlan as GuardRenewalPlan,
  defineInspectMarker,
} from './guard.js';
import { defineBuiltinKind, type GuardKind } from './guard-kind.js';
// A cycle, read only at call time: the class imports this module for the
// expiry's guard, and this module reads a value's guards through the class.
import { builtinHooksOf, renewOwned, type Sensitive } from './sensitive-string.js';

/**
 * The intrinsic `getTime`, so a deadline is read from a Date's internal slot.
 *
 * Calling it verifies the internal slot across realms and bypasses an
 * instance's overridden `getTime`, which could otherwise report one deadline to
 * the constructor and another to anything else that inspected the same object.
 */
// eslint-disable-next-line @typescript-eslint/unbound-method -- detaching it is the point, per the note above; it is invoked with an explicit receiver via .call()
const DATE_GET_TIME = Date.prototype.getTime;

/**
 * The largest time value ECMAScript can represent, from the Date specification.
 *
 * A duration is only bounded by the float range, so a deadline computed from one
 * can land past this. Such a deadline is worse than useless: `new Date()` of it
 * is an Invalid Date, `now < deadline` is true forever, and `toISOString()`
 * throws when the value is serialized. A deadline that can never be reached is
 * the same as no deadline at all, so it is rejected rather than accepted as one.
 */
const MAX_TIMESTAMP = 8_640_000_000_000_000;

/**
 * Describe a rejected option without disclosing it.
 */
function describeType(value: unknown): string {
  return value === null ? 'null' : typeof value;
}

/**
 * Raised when an operation needs the raw value of an expired instance.
 *
 * Callers distinguish this from a policy denial to decide whether to fetch a
 * fresh secret or to fail the request outright.
 */
export class ExpiredSensitiveValueError extends GuardRefusal {
  override readonly name = 'ExpiredSensitiveValueError';
  override readonly slot = 'expired' as const;
  override readonly code = 'expired-value';

  /**
   * @param key - The key the value had in a worker payload, when the expiry
   *   was found at that boundary. The label is the value's own name and the
   *   key is the caller's, and a handler fixing a handoff needs the second.
   */
  constructor(
    readonly expiredAt: Date,
    readonly attemptedAt: Date,
    readonly label?: string,
    readonly key?: string
  ) {
    super(
      `Sensitive value${label !== undefined ? ` '${label}'` : ''}` +
        `${key !== undefined ? ` (payload key '${key}')` : ''} expired at ` +
        expiredAt.toISOString()
    );
  }

  /** Milliseconds between the deadline and the attempted access. */
  get expiredFor(): number {
    return this.attemptedAt.getTime() - this.expiredAt.getTime();
  }
}

// The refusal lives beside the base's other refusals, because the base raises
// it for a derivative without loading this module.
export { RenewalNotAllowedError, type RenewalRefusal } from './errors.js';

/**
 * Expiry state, shared by reference between a value and everything derived from
 * it, so a substring of an expiring value expires with it and a renewal of the
 * original is seen by every derivative.
 */
export interface ExpiryState {
  /** Deadline, epoch milliseconds, or `undefined` when the value does not expire. */
  deadline: number | undefined;
  /**
   * Latest deadline any renewal may reach, epoch milliseconds. The policy's
   * `maxTtl` measured from construction, so the cap is absolute rather than
   * something a renewal can push forward.
   */
  readonly lifetimeCap: number | undefined;
  readonly allowRenewal: boolean;
  readonly maxRenewals: number | undefined;
  renewalCount: number;
  readonly onExpire: (() => void) | undefined;
  /** Whether `onExpire` has already fired for the current deadline. */
  notified: boolean;
}

/**
 * Validate a duration in milliseconds.
 *
 * Zero is a valid duration and means "already expired". Rejecting it, or
 * testing the option for truthiness, would turn the most conservative TTL a
 * caller can ask for into no TTL at all.
 */
function requireDuration(value: unknown, name: string): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'number') {
    throw new TypeError(
      `SensitiveString: ${name} must be a number of milliseconds, received ${describeType(value)}`
    );
  }

  if (!Number.isFinite(value) || value < 0) {
    throw new RangeError(`SensitiveString: ${name} must be a non-negative, finite number`);
  }

  return value;
}

/**
 * Validate an absolute deadline and read it as epoch milliseconds.
 *
 * The result is a number, so a caller that mutates the Date it passed does not
 * move a deadline the library already accepted.
 */
function requireDeadline(value: unknown, name: string): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  let time: number;
  try {
    time = DATE_GET_TIME.call(value as Date);
  } catch {
    throw new TypeError(`SensitiveString: ${name} must be a Date, received ${describeType(value)}`);
  }

  if (!Number.isFinite(time)) {
    throw new RangeError(`SensitiveString: ${name} must be a valid Date`);
  }

  return time;
}

/**
 * Reject a computed deadline that no Date can represent.
 */
function requireRepresentable(deadline: number, name: string): number {
  if (deadline > MAX_TIMESTAMP) {
    throw new RangeError(
      `SensitiveString: ${name} puts the deadline past the largest representable date, ` +
        new Date(MAX_TIMESTAMP).toISOString()
    );
  }

  return deadline;
}

/**
 * Validate a renewal budget.
 */
function requireCount(value: unknown, name: string): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'number') {
    throw new TypeError(
      `SensitiveString: ${name} must be a number, received ${describeType(value)}`
    );
  }

  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`SensitiveString: ${name} must be a non-negative integer`);
  }

  return value;
}

function requireFunction(value: unknown, name: string): (() => void) | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'function') {
    throw new TypeError(
      `SensitiveString: ${name} must be a function, received ${describeType(value)}`
    );
  }

  return value as () => void;
}

function requireBoolean(value: unknown, name: string): boolean | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value !== 'boolean') {
    throw new TypeError(
      `SensitiveString: ${name} must be a boolean, received ${describeType(value)}`
    );
  }

  return value;
}

/**
 * Decide whether this value may ever be renewed.
 *
 * A policy that sets `allowRenewal: false` is a prohibition and the instance
 * option cannot lift it, because a control every caller can switch off is not a
 * control. A policy that says nothing, or that permits renewal, leaves the
 * decision to the caller, whose default is the class default: credentials are
 * not renewable, everything else is.
 */
function resolveAllowRenewal(
  requested: unknown,
  klass: SensitivityClass,
  policy: SensitivityPolicy
): boolean {
  const allowed = ownedField(policy, 'allowRenewal') as boolean | undefined;

  if (allowed === false) {
    return false;
  }

  return requireBoolean(requested, 'allowRenewal') ?? allowed ?? klass !== 'credential';
}

/**
 * The expiry options of one value, read once and checked as far as they can be
 * without the policy. `allowRenewal` is checked only when the policy leaves the
 * decision to the caller, as it always has been.
 */
interface ExpiryRequest {
  readonly ttl: number | undefined;
  readonly absolute: number | undefined;
  readonly allowRenewal: unknown;
  readonly maxRenewals: number | undefined;
  readonly onExpire: (() => void) | undefined;
}

const NO_REQUEST: ExpiryRequest = Object.freeze({
  ttl: undefined,
  absolute: undefined,
  allowRenewal: undefined,
  maxRenewals: undefined,
  onExpire: undefined,
});

/** The options `ttlGuard()` takes, as the constructor names them. */
export type ExpiryOptions = Pick<
  SensitiveStringOptions,
  'ttl' | 'expiresAt' | 'allowRenewal' | 'maxRenewals' | 'onExpire'
>;

/**
 * Read and check the expiry options.
 *
 * @throws TypeError If an option has the wrong type.
 * @throws RangeError If a duration is negative or a Date is invalid.
 * @throws Error If both `ttl` and `expiresAt` are given.
 */
function readExpiryRequest(options: ExpiryOptions): ExpiryRequest {
  const ttl = requireDuration(options.ttl, 'ttl');
  const absolute = requireDeadline(options.expiresAt, 'expiresAt');

  if (ttl !== undefined && absolute !== undefined) {
    throw new Error(
      'SensitiveString: ttl and expiresAt are mutually exclusive; pass a duration or a deadline'
    );
  }

  return {
    ttl,
    absolute,
    allowRenewal: ownedField(options, 'allowRenewal'),
    maxRenewals: requireCount(options.maxRenewals, 'maxRenewals'),
    onExpire: requireFunction(options.onExpire, 'onExpire'),
  };
}

/**
 * Build the expiry state of a newly constructed value, from its request and
 * the policy it is read under.
 *
 * Every deadline is decided here, at creation, so a policy change later in the
 * process cannot extend the life of a value that already exists.
 *
 * @throws TypeError If `allowRenewal` or a policy duration has the wrong type.
 * @throws RangeError If a policy duration is negative, or the deadline is past the largest date.
 * @throws Error If the policy requires an expiration and none was set.
 */
function planExpiry(
  _handle: Guard,
  { klass, policy, label }: BuiltinContext,
  request: ExpiryRequest
): ExpiryHooks {
  const createdAt = Date.now();
  const { ttl, absolute } = request;

  const maxTtl = requireDuration(policy.maxTtl, 'policy maxTtl');
  const lifetimeCap = maxTtl === undefined ? undefined : createdAt + maxTtl;

  let deadline: number | undefined;
  if (ttl !== undefined) {
    deadline = createdAt + ttl;
  } else if (absolute !== undefined) {
    deadline = absolute;
  } else {
    const defaultTtl = requireDuration(policy.defaultTtl, 'policy defaultTtl');
    deadline = defaultTtl === undefined ? undefined : createdAt + defaultTtl;
  }

  // The cap applies to a deadline the caller chose as well as to one the policy
  // supplied, and it applies even when neither set a deadline at all. A class
  // that caps its lifetime has no unexpiring values.
  if (lifetimeCap !== undefined) {
    deadline = deadline === undefined ? lifetimeCap : Math.min(deadline, lifetimeCap);
  }

  // After the cap, which can bring an out-of-range deadline back into range. A
  // class that caps its lifetime has already decided how long is too long.
  if (deadline !== undefined) {
    requireRepresentable(deadline, 'the requested lifetime');
  }

  if (deadline === undefined && policy.requireExpiration === true) {
    throw new Error(
      `SensitiveString: sensitivity class '${klass}' requires an expiration; ` +
        'pass ttl or expiresAt'
    );
  }

  // One literal, with the hooks shared by every expiry guard rather than
  // closures made per value, so every expiry guard has one shape and the
  // gate's read of it stays fast.
  return {
    deadline,
    lifetimeCap,
    allowRenewal: resolveAllowRenewal(request.allowRenewal, klass, policy),
    maxRenewals: request.maxRenewals,
    renewalCount: 0,
    onExpire: request.onExpire,
    notified: false,
    label,
    check: neverCalled,
    planRenewal: planGuardRenewal,
  };
}

// Never called: the first expiry guard of a value carries the group check,
// which decides for all of them, and the rest carry none.
function neverCalled(): void {}

/** `planRenewal` of every expiry guard's hooks, called as their method. */
function planGuardRenewal(this: ExpiryHooks, given: unknown): GuardRenewalPlan {
  const { additionalTtl, options } = requireRenewal(given);
  const plan = planRenewal(this, additionalTtl, options, this.label);

  return {
    details: renewAuditDetails(this, plan),
    // An arrow, so the commit writes the hooks it was planned on.
    commit: () => {
      this.deadline = plan.next;
      this.renewalCount++;
      // The new deadline is a new expiration, so its own notification is due.
      this.notified = false;
    },
  };
}

/**
 * The deadline this state has passed, or `undefined` while it is still live.
 *
 * A value is not usable at its own expiry instant, so the comparison is
 * inclusive. When `notify` is set, the first detection fires `onExpire`; the
 * flag is raised before the call, so a callback that reaches back into the
 * value cannot start an unbounded recursion.
 */
function expiredDeadline(state: ExpiryState, now: number, notify: boolean): number | undefined {
  const { deadline } = state;

  if (deadline === undefined || now < deadline) {
    return undefined;
  }

  if (notify && !state.notified) {
    state.notified = true;

    // Called as a plain function, never as a method of the state: a callback
    // written as a method would otherwise get the guard's own state as `this`,
    // and could move its deadline or plan a renewal with no `renew()`, no
    // policy and no audit.
    const { onExpire } = state;

    try {
      if (onExpire !== undefined) {
        Reflect.apply(onExpire, undefined, []);
      }
    } catch {
      // A notification that fails must not replace the expiry error with its
      // own, which would hide why the operation was denied.
    }
  }

  return deadline;
}

/**
 * A renewal that has been decided but not committed.
 */
interface DeadlinePlan {
  /** The deadline in force before the renewal. */
  readonly previous: number;
  /** The deadline the renewal would set. */
  readonly next: number;
}

/**
 * The deadline a renewal would produce, without committing it.
 *
 * Separating the decision from the commit keeps a refused renewal out of the
 * audit log, and lets an audit hook that throws stop the extension.
 *
 * @throws RangeError If `additionalTtl` is not a positive, finite number.
 * @throws RenewalNotAllowedError If the value cannot be renewed, or the cap leaves no room.
 */
function planRenewal(
  state: ExpiryState,
  additionalTtl: number,
  options: RenewalOptions,
  label: string | undefined
): DeadlinePlan {
  const previous = state.deadline;

  if (previous === undefined) {
    throw new RenewalNotAllowedError('no-expiration', label);
  }

  if (!state.allowRenewal) {
    throw new RenewalNotAllowedError('policy', label);
  }

  if (state.maxRenewals !== undefined && state.renewalCount >= state.maxRenewals) {
    throw new RenewalNotAllowedError('exhausted', label);
  }

  if (typeof additionalTtl !== 'number') {
    throw new TypeError(
      'renew: additionalTtl must be a number of milliseconds, received ' +
        describeType(additionalTtl)
    );
  }

  if (!Number.isFinite(additionalTtl) || additionalTtl <= 0) {
    throw new RangeError('renew: additionalTtl must be a positive, finite number');
  }

  const maxExtension = requireDeadline(options.maxExtension, 'maxExtension');
  const now = Date.now();

  // An expired value extends from now rather than from its lapsed deadline, so
  // a renewal grants the full duration asked for instead of a fraction of it.
  let next = Math.max(previous, now) + additionalTtl;

  if (maxExtension !== undefined) {
    next = Math.min(next, maxExtension);
  }

  if (state.lifetimeCap !== undefined) {
    next = Math.min(next, state.lifetimeCap);
  }

  requireRepresentable(next, 'additionalTtl');

  // Reporting success for a renewal a cap swallowed would leave the caller
  // believing an expired value is live again.
  if (next <= previous) {
    throw new RenewalNotAllowedError('capped', label);
  }

  return { previous, next };
}

/**
 * The audit record for a committed renewal.
 *
 * Deadlines are ISO strings rather than Dates: an audit sink receives a record
 * it can serialize directly and cannot use to move a deadline.
 */
function renewAuditDetails(state: ExpiryState, plan: DeadlinePlan): RenewAuditDetails {
  return Object.freeze({
    operation: 'renew' as const,
    previousExpiresAt: new Date(plan.previous).toISOString(),
    expiresAt: new Date(plan.next).toISOString(),
    renewalCount: state.renewalCount + 1,
  });
}

/**
 * The earliest deadline among these states that has passed, or `undefined`
 * while every one is live.
 *
 * Every state is checked rather than only the first match, so a derivative of
 * two expiring values fires both `onExpire` callbacks. The clock is read at
 * most once, and only when a state can expire.
 */
function expiredAmong(states: readonly ExpiryState[], notify: boolean): number | undefined {
  let now = -1;
  let earliest: number | undefined;

  for (const state of states) {
    if (state.deadline === undefined) {
      continue;
    }

    if (now < 0) {
      now = Date.now();
    }

    const deadline = expiredDeadline(state, now, notify);

    if (deadline !== undefined && (earliest === undefined || deadline < earliest)) {
      earliest = deadline;
    }
  }

  return earliest;
}

/** The earliest deadline among these states, or `undefined` when none expires. */
function earliestDeadline(states: readonly ExpiryState[]): number | undefined {
  let earliest: number | undefined;

  for (const { deadline } of states) {
    if (deadline !== undefined && (earliest === undefined || deadline < earliest)) {
      earliest = deadline;
    }
  }

  return earliest;
}

/**
 * ISO 8601 renderings of deadlines, memoized.
 *
 * `serialize()` formatted one on every call, which cost more than the rest of
 * the method put together. A deadline is a plain number that already travels
 * on the wire in this form, so nothing secret is held here. Keyed by the
 * deadline itself, so a renewal misses and re-renders on its own.
 */
const isoDeadlines = new Map<number, string>();

function isoDeadline(deadline: number): string {
  let iso = isoDeadlines.get(deadline);

  if (iso === undefined) {
    iso = new Date(deadline).toISOString();

    // A service with many distinct deadlines must not grow this without bound.
    if (isoDeadlines.size >= 256) {
      isoDeadlines.clear();
    }

    isoDeadlines.set(deadline, iso);
  }

  return iso;
}

/**
 * An expiry guard's hooks, which are its expiry state too, so the group check
 * and the members read the deadline without a map or an array per read.
 */
type ExpiryHooks = GuardHooks & ExpiryState & { readonly label: string | undefined };

/** What a renewal through the guard asks for: `renew()`'s two arguments. */
export interface DeadlineRenewal {
  readonly additionalTtl: number;
  readonly options?: RenewalOptions;
}

function requireRenewal(request: unknown): { additionalTtl: number; options: RenewalOptions } {
  if (typeof request !== 'object' || request === null || !('additionalTtl' in request)) {
    throw new TypeError(
      "renewGuard: a 'ttl' guard renews with { additionalTtl, options }, received " +
        describeType(request)
    );
  }

  const { additionalTtl, options } = request as DeadlineRenewal;

  if (options !== undefined && (typeof options !== 'object' || options === null)) {
    throw new TypeError(
      `renewGuard: a 'ttl' guard's renewal options must be an object, received ${describeType(options)}`
    );
  }

  return { additionalTtl, options: options === undefined ? {} : options };
}

/**
 * Every deadline of a value at once, as the inline check did: the earliest
 * that has passed is reported, and every expired source is notified. A renewal
 * passes, since extending a lapsed deadline is what it is for.
 */
const checkDeadlines: GroupCheck = (hooks, access, _ctx, label) => {
  if (access === 'renew') {
    return;
  }

  const expired = Array.isArray(hooks)
    ? expiredAmong(hooks as readonly ExpiryHooks[], true)
    : expiredOne(hooks as ExpiryHooks);

  if (expired !== undefined) {
    throw new ExpiredSensitiveValueError(new Date(expired), new Date(), label);
  }
};

/** `expiredAmong()` of a value's one deadline, without the array. */
function expiredOne(state: ExpiryState): number | undefined {
  return state.deadline === undefined ? undefined : expiredDeadline(state, Date.now(), true);
}

/** The spec for an expiry request already read and checked. */
function guardFor(request: ExpiryRequest): GuardSpec {
  return defineBuiltinGuard('expired', 'ttl', planExpiry, checkDeadlines, request);
}

/** The guard a policy's deadline gives a value whose caller set none. */
const POLICY_DEADLINE = guardFor(NO_REQUEST);

/**
 * The spec of the guard a value built with `ttl` or `expiresAt` gets, and with
 * `allowRenewal`, `maxRenewals` and `onExpire`, which only mean something with
 * a deadline. It refuses a read or a comparison once the deadline has passed,
 * and passes a renewal, which it plans itself through `renewGuard()`.
 *
 * The deadline is decided when a value is built, under that value's policy:
 * `maxTtl` caps it and `allowRenewal: false` forbids renewing it. A value
 * whose class has the ttl kind may have one of these, no more.
 *
 * @throws TypeError If an option has the wrong type, or neither `ttl` nor `expiresAt` is given.
 * @throws RangeError If a duration is negative or a Date is invalid.
 * @throws Error If both `ttl` and `expiresAt` are given.
 */
export function ttlGuard(options: ExpiryOptions): GuardSpec {
  if (typeof options !== 'object' || options === null) {
    throw new TypeError(`ttlGuard: expected an options object, received ${describeType(options)}`);
  }

  const request = readExpiryRequest(options);

  if (request.ttl === undefined && request.absolute === undefined) {
    throw new TypeError('ttlGuard: expected ttl or expiresAt');
  }

  return guardFor(request);
}

/**
 * The guard spec today's expiry options stand for, if any is set.
 *
 * @throws TypeError If an option has the wrong type.
 * @throws RangeError If a duration is negative or a Date is invalid.
 * @throws Error If both `ttl` and `expiresAt` are given.
 */
export function ttlSpec(options: SensitiveStringOptions): GuardSpec | undefined {
  const request = readExpiryRequest(options);
  const set =
    request.ttl !== undefined ||
    request.absolute !== undefined ||
    request.allowRenewal !== undefined ||
    request.maxRenewals !== undefined ||
    request.onExpire !== undefined;

  return set ? guardFor(request) : undefined;
}

/** The expiry states of the ttl guards among these handles. */
export function deadlinesOf(guards: readonly Guard[]): ExpiryState[] {
  const found: ExpiryState[] = [];

  for (const guard of guards) {
    // Only the package's guards can be of this kind; `defineGuard()` refuses it.
    if (guardKind(guard) === 'ttl') {
      const hooks = builtinHooksFor(guard) as ExpiryHooks | undefined;

      if (hooks !== undefined) {
        found.push(hooks);
      }
    }
  }

  return found;
}

/** Whether any of these states has passed its deadline, without notifying. */
export function isPastDeadline(states: readonly ExpiryState[]): boolean {
  return expiredAmong(states, false) !== undefined;
}

// What an inspection reports of a deadline that has passed, without firing
// `onExpire`: printing a value is not using it.
defineInspectMarker('ttl', (hooks) =>
  isPastDeadline([hooks as ExpiryHooks]) ? ' EXPIRED' : undefined
);

/**
 * The ttl kind. A deadline travels as `expiresAt`, the earliest of a value's,
 * on both sends, and is rebuilt as a deadline the receiver's own policy caps.
 * Renewal permission and counts are decided by the receiver and never cross:
 * taking them from a payload would let a sender declare a credential renewable.
 *
 * Its `shape()` gives a value whose caller set no deadline the policy's, when
 * the policy has `defaultTtl`, `maxTtl` or `requireExpiration`, and refuses a
 * second deadline on one value.
 */
export const ttlGuardKind: GuardKind = defineBuiltinKind({
  kind: 'ttl',
  fields: ['expiresAt'],
  policyFields: ['allowRenewal', 'defaultTtl', 'maxTtl', 'requireExpiration'],
  shape: (specs, policy) => {
    if (specs.length > 1) {
      throw new Error(
        'SensitiveString: a value has one deadline; give ttl or expiresAt, or one ttlGuard(), ' +
          'not several'
      );
    }

    if (
      specs.length === 0 &&
      (policy.defaultTtl !== undefined ||
        policy.maxTtl !== undefined ||
        policy.requireExpiration === true)
    ) {
      return [POLICY_DEADLINE];
    }

    return specs;
  },
  encode: (guards) => {
    const deadline = earliestDeadline(deadlinesOf(guards));
    return deadline === undefined ? 'drop' : { expiresAt: isoDeadline(deadline) };
  },
  decode: (fields) => {
    const { expiresAt } = fields;

    if (expiresAt === undefined) {
      return [];
    }

    if (typeof expiresAt !== 'string') {
      throw new Error('Invalid SerializedSensitiveString: expiresAt must be an ISO 8601 string');
    }

    const time = new Date(expiresAt).getTime();

    if (Number.isNaN(time)) {
      throw new Error(
        `Invalid SerializedSensitiveString: expiresAt '${expiresAt}' is not a valid date`
      );
    }

    // Every field named, where a spread of `NO_REQUEST` would do: spreading a
    // frozen object cost a payload with a deadline about 150 ns.
    return [
      guardFor({
        ttl: undefined,
        absolute: time,
        allowRenewal: undefined,
        maxRenewals: undefined,
        onExpire: undefined,
      }),
    ];
  },
});

function deadlinesOfValue(value: Sensitive<SensitivityClass>, ownOnly: boolean): ExpiryState[] {
  return builtinHooksOf(value, 'ttl', ownOnly) as ExpiryHooks[];
}

/**
 * The deadline after which a value can no longer be read, if it has one: the
 * earliest of every value it came from. A copy, so it cannot move the deadline.
 */
export function expiresAt(value: Sensitive<SensitivityClass>): Date | undefined {
  const earliest = earliestDeadline(deadlinesOfValue(value, false));
  return earliest === undefined ? undefined : new Date(earliest);
}

/**
 * Whether a deadline has passed. The first detection fires the `onExpire`
 * callback of every expired source.
 */
export function isExpired(value: Sensitive<SensitivityClass>): boolean {
  return expiredAmong(deadlinesOfValue(value, false), true) !== undefined;
}

/** Milliseconds until the deadline, `-1` once it has passed, or `undefined` without one. */
export function ttlRemaining(value: Sensitive<SensitivityClass>): number | undefined {
  const earliest = earliestDeadline(deadlinesOfValue(value, false));

  if (earliest === undefined) {
    return undefined;
  }

  const remaining = earliest - Date.now();
  return remaining <= 0 ? -1 : remaining;
}

/**
 * Whether `renew()` would be accepted right now, as far as the deadline goes:
 * the value owns one, may renew it, and has renewals left.
 */
export function isRenewable(value: Sensitive<SensitivityClass>): boolean {
  const own = deadlinesOfValue(value, true)[0];

  if (own === undefined || own.deadline === undefined || !own.allowRenewal) {
    return false;
  }

  return own.maxRenewals === undefined || own.renewalCount < own.maxRenewals;
}

/** How many times a value has extended the deadline it owns; `0` for a derivative. */
export function renewalCount(value: Sensitive<SensitivityClass>): number {
  return deadlinesOfValue(value, true)[0]?.renewalCount ?? 0;
}

/**
 * Extend the deadline a value owns, in `renew()`'s order: a cleared value, a
 * derivative, every guard's renewal check, the plan, the policy, the audit
 * hook, and only then the new deadline.
 */
export function renew(
  value: Sensitive<SensitivityClass>,
  additionalTtl: number,
  options: RenewalOptions,
  ctx: RevealContext | undefined
): void {
  renewOwned(
    value,
    'ttl',
    { additionalTtl, options } satisfies DeadlineRenewal,
    ctx,
    (label) => new RenewalNotAllowedError('no-expiration', label)
  );
}
