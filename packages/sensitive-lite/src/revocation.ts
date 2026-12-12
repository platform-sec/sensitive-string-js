import { GuardRefusal } from './errors.js';
import { getGlobalSingleton } from './global-state.js';
import {
  builtinHooksFor,
  defineBuiltinGuard,
  guardKind,
  specKind,
  type Guard,
  type GuardAccess,
  type GuardHooks,
  type GuardSpec,
  defineInspectMarker,
} from './guard.js';
import { defineBuiltinKind, keepSpecs, type GuardKind } from './guard-kind.js';
import {
  adoptLists,
  countLists,
  describeType,
  emptyLists,
  pruneLists,
  requireLabel,
  requireReason,
  revokeLabel,
  revokePattern,
  type RevocationLists,
  type RevocationRecord,
  type Revocations,
} from './revocation-lists.js';
// A cycle, read only at call time: the class imports this module for the
// guard and the kind, and the member functions below read a value's guards
// through the class.
import { guardsOf, type Sensitive } from './sensitive-string.js';
import type {
  RevealContext,
  RevocationRegistry,
  RevocationScope,
  RevokeAuditDetails,
  SensitivityClass,
} from './types.js';

export { Revocations, type RevocationRecord } from './revocation-lists.js';

/**
 * Raised when an operation needs the raw value of a revoked instance.
 *
 * `scope` says which of the four revocation sources refused, and separates a
 * value somebody revoked from one whose registry could not be reached: the
 * first is permanent and the caller fetches a new secret, the second may clear
 * and the caller may retry.
 *
 * `reason` and `label` are developer-supplied text and appear in the message.
 * Neither may carry any part of the protected value.
 */
export class RevokedSensitiveValueError extends GuardRefusal {
  override readonly name = 'RevokedSensitiveValueError';
  override readonly slot = 'revoked' as const;
  override readonly code = 'revoked-value';

  readonly scope: RevocationScope;

  constructor(
    readonly reason: string,
    readonly revokedAt: Date,
    readonly label?: string,
    scope: RevocationScope = 'instance',
    cause?: unknown
  ) {
    const named = label !== undefined ? ` '${label}'` : '';
    const message =
      scope === 'unavailable'
        ? `Sensitive value${named} cannot be read: ${reason}`
        : `Sensitive value${named} was revoked at ${revokedAt.toISOString()}: ${reason}`;

    super(message, cause === undefined ? undefined : { cause });
    this.scope = scope;
  }
}

/**
 * A value's own revocation state, shared by reference between a value and
 * everything derived from it. It is the hooks object of the value's revocation
 * guard, so it lives on the guard and nowhere else.
 *
 * `label` is the label the owning value was constructed with, which is what
 * label and pattern revocation match. A derived value is matched against the
 * labels of the values it came from rather than against the label the
 * derivation gave it, because no value was ever constructed under that one.
 */
export interface RevocationCell {
  /**
   * The revocation observed for this value. Latched: assigned once and never
   * cleared, so pruning the entry that produced it cannot bring the value back.
   */
  record: RevocationRecord | undefined;
  /**
   * The generation of `lists` at which this cell was last found clean, or `-1`
   * when it has never been checked. Comparing it is what keeps a read that
   * revokes nothing from walking the pattern list.
   */
  generation: number;
  readonly label: string | undefined;
  readonly registry: RevocationRegistry | undefined;
  /**
   * The label and pattern lists of the value's class (its `revocations`
   * option), or `undefined` for a class given none, whose values only a
   * registry, `revoke()` or a payload marked revoked can refuse.
   */
  readonly lists: RevocationLists | undefined;
}

/** A revocation guard's hooks, which are its cell. */
interface RevocationHooks extends RevocationCell, GuardHooks {}

/**
 * The process-global label and pattern lists, which `SensitiveString` reads and
 * `revokeByLabel()`, `revokeByPattern()` and `pruneRevocations()` write.
 *
 * The Symbol.for()-backed singleton keeps a revocation visible when an
 * application loads more than one physical copy of core. Like the policy
 * registry, it is mutable process-global state: it protects against a stale
 * secret and a misconfiguration, not against code already executing in the
 * process, which can revoke anything or prune anything.
 */
const processLists = getGlobalSingleton<RevocationLists>('revocations', emptyLists);

/**
 * The process-global lists as a `Revocations`, for a class that should be
 * reached by `revokeByLabel()` and `revokeByPattern()` as `SensitiveString` is:
 * `createSensitive({ kinds: [revocationKind], revocations: processRevocations })`.
 */
export const processRevocations: Revocations = adoptLists(processLists);

/**
 * Revoke every value constructed under a label, for `SensitiveString` and every
 * class given `processRevocations`. A class from `createSensitive()` given
 * lists of its own, or none, is not reached.
 *
 * The first revocation of a label wins: a second call leaves the original
 * reason and timestamp in place, because a revocation is a fact that already
 * happened and re-stating it does not change when it did.
 *
 * @throws TypeError If `label` or `reason` is not a string.
 * @throws RangeError If `label` is empty.
 */
export function revokeByLabel(label: string, reason: string): void {
  revokeLabel(processLists, label, reason, 'revokeByLabel');
}

/**
 * Revoke every value whose construction label matches a pattern, for
 * `SensitiveString` and every class given `processRevocations`.
 *
 * The pattern is copied out of the caller's RegExp, so mutating theirs
 * afterwards changes nothing, and the copy drops `g` and `y`, which would
 * otherwise make it match every other time it was consulted.
 *
 * @throws TypeError If `pattern` is not a regular expression, if `reason` is
 *   not a string, or if the pattern nests quantifiers.
 */
export function revokeByPattern(pattern: RegExp, reason: string): void {
  revokePattern(processLists, pattern, reason, 'revokeByPattern');
}

/**
 * Drop label and pattern revocations recorded before a cutoff, and report how
 * many were dropped.
 *
 * The lists hold strong references and grow for the life of the process, so
 * something has to be able to shrink them. Dropping an entry while a value it
 * matches is still reachable would bring that value back, so this is only safe
 * once every instance that could match has been collected: after a rotation has
 * drained, after the request that held the value has finished, at a point where
 * the process no longer holds a reference to anything constructed under the
 * label. A value that has already been refused stays refused whatever is
 * pruned, because the refusal is latched onto the value when it is observed.
 *
 * @param olderThan - A Date or epoch milliseconds. Entries recorded strictly
 *   before it are dropped.
 */
export function pruneRevocations(olderThan: Date | number): number {
  return pruneLists(processLists, olderThan, 'pruneRevocations');
}

/** How many label and pattern revocations the process is holding. */
export function revocationCount(): { labels: number; patterns: number } {
  return countLists(processLists);
}

/**
 * A revocation list held in this process, for callers who want a scope smaller
 * than the whole process, and the shape a store-backed registry implements.
 */
export class RevocationList implements RevocationRegistry {
  readonly #entries = new Map<string, RevocationRecord>();

  /**
   * Revoke a label. The first revocation of a label wins, as it does globally.
   *
   * @throws TypeError If `label` or `reason` is not a string.
   * @throws RangeError If `label` is empty.
   */
  revoke(label: string, reason: string): void {
    const key = requireLabel(label, 'RevocationList.revoke');
    const why = requireReason(reason, 'RevocationList.revoke');

    if (!this.#entries.has(key)) {
      this.#entries.set(key, Object.freeze({ reason: why, at: Date.now(), scope: 'registry' }));
    }
  }

  isRevoked(label: string | undefined): boolean {
    return label !== undefined && this.#entries.has(label);
  }

  getReason(label: string): string | undefined {
    return this.#entries.get(label)?.reason;
  }

  /** When a label was revoked, or `undefined` when it was not. */
  revokedAt(label: string): Date | undefined {
    const at = this.#entries.get(label)?.at;
    return at === undefined ? undefined : new Date(at);
  }

  /** Drop entries recorded before a cutoff. The caveat on {@link pruneRevocations} applies. */
  prune(olderThan: Date | number): number {
    const cutoff = typeof olderThan === 'number' ? olderThan : olderThan.getTime();
    let dropped = 0;

    for (const [label, record] of this.#entries) {
      if (record.at < cutoff) {
        this.#entries.delete(label);
        dropped++;
      }
    }

    return dropped;
  }

  get size(): number {
    return this.#entries.size;
  }
}

/**
 * The guard every value of a class with the revocation kind gets, given no
 * registry: one shared spec, since the label comes from the value.
 */
const REVOCATION_SPEC: GuardSpec = defineBuiltinGuard(
  'revoked',
  'revocation',
  (_handle, { label, revocations }) => revocationHooks(undefined, label, undefined, revocations)
);

/**
 * The revocation guard for a value, given its `revocationRegistry` option as
 * read: the shared spec without one, and one that checks the registry with it.
 * The registry is checked here, where the class reads the option, which is
 * where it was checked before revocation became a guard.
 *
 * @internal
 */
export function revocationSpec(registry: unknown): GuardSpec {
  if (registry === undefined) {
    return REVOCATION_SPEC;
  }

  return registrySpec(requireRegistry(registry, 'SensitiveString: revocationRegistry'));
}

function registrySpec(registry: RevocationRegistry): GuardSpec {
  return defineBuiltinGuard('revoked', 'revocation', (_handle, { label, revocations }) =>
    revocationHooks(undefined, label, registry, revocations)
  );
}

/**
 * The spec of a revocation guard that asks `registry` about the value's label
 * on every read, as well as its class's `revocations` lists. A value given one checks
 * the registry whatever its class; a class given `revocationKind` then adds no
 * revocation guard of its own to the value.
 *
 * `SensitiveString` builds this from the `revocationRegistry` option.
 *
 * @throws TypeError If `registry` has no `isRevoked` method.
 */
export function revocationGuard(registry: RevocationRegistry): GuardSpec {
  return registrySpec(requireRegistry(registry, 'revocationGuard: the registry'));
}

/**
 * Whether a spec is a revocation guard's. A payload marked revoked gives the
 * value one, and then the class does not add another.
 *
 * @internal
 */
export function isRevocationSpec(spec: GuardSpec): boolean {
  return specKind(spec) === 'revocation';
}

/** A payload's revocation, latched when the rebuilt value's guard is created. */
function wireRevokedSpec(reason: string): GuardSpec {
  return defineBuiltinGuard('revoked', 'revocation', (_handle, { label, revocations }) =>
    revocationHooks(
      Object.freeze({ reason, at: Date.now(), scope: 'wire' }),
      label,
      undefined,
      revocations
    )
  );
}

/**
 * @throws TypeError If `revocationRegistry` is not an object with an `isRevoked` method.
 */
function requireRegistry(registry: unknown, name: string): RevocationRegistry {
  if (typeof registry !== 'object' || registry === null) {
    throw new TypeError(`${name} must be an object, received ${describeType(registry)}`);
  }

  if (typeof (registry as Partial<RevocationRegistry>).isRevoked !== 'function') {
    throw new TypeError(`${name} must have an isRevoked method`);
  }

  return registry as RevocationRegistry;
}

/**
 * One literal per value, with the check a shared function rather than a method
 * of the literal, which would be a new function per value.
 */
function revocationHooks(
  record: RevocationRecord | undefined,
  label: string | undefined,
  registry: RevocationRegistry | undefined,
  lists: RevocationLists | undefined
): RevocationHooks {
  return { record, generation: -1, label, registry, lists, check: checkRevocation };
}

/**
 * The revocation guard's check. Refuses every access, a renewal included: a
 * revoked value must never look renewable, and a lifecycle control that keeps
 * working on one is one somebody will eventually mistake for the value working.
 * `label` is the label of the value being read, for the message; the cell
 * matches the lists against the label its own value was constructed with.
 */
function checkRevocation(
  this: RevocationHooks,
  _access: GuardAccess,
  _ctx: RevealContext | undefined,
  label: string | undefined
): void {
  const record = cellInForce(this);

  if (record !== undefined) {
    throw new RevokedSensitiveValueError(
      record.reason,
      new Date(record.at),
      label,
      record.scope,
      record.cause
    );
  }
}

/**
 * Search the cell's lists, and cache a clean answer against the generation it
 * was taken at.
 *
 * Only ever called when the generation has moved, so a cell that has looked
 * once does not search again until something is revoked or pruned. The
 * comparison that decides that is inline at both call sites rather than here,
 * so the common case reaches no call at all.
 */
function searchLists(
  cell: RevocationCell,
  lists: RevocationLists,
  generation: number
): RevocationRecord | undefined {
  const { label } = cell;

  if (label !== undefined) {
    const byLabel = lists.labels.get(label);

    if (byLabel !== undefined) {
      return byLabel;
    }

    for (const { pattern, record } of lists.patterns) {
      if (pattern.test(label)) {
        return record;
      }
    }
  }

  cell.generation = generation;
  return undefined;
}

/**
 * Ask an external registry, failing closed.
 *
 * A registry that throws is a store that could not be reached, and a value
 * whose revocation cannot be checked is not one to hand out. So is a registry
 * that answers with anything but a boolean: an `async isRevoked` returns a
 * Promise, which is truthy and would revoke everything if truthiness were the
 * test, and is not `true`, so it would revoke nothing if strict equality were.
 * Refusing the answer catches the mistake instead of quietly picking one of
 * those two failures.
 *
 * Neither refusal is latched. Both describe the registry rather than the value,
 * and a store that comes back must be able to answer again.
 */
function registryRevocation(cell: RevocationCell): RevocationRecord | undefined {
  const { registry } = cell;

  if (registry === undefined) {
    return undefined;
  }

  let answer: unknown;

  try {
    answer = registry.isRevoked(cell.label);
  } catch (cause) {
    return {
      reason: 'the revocation registry is unreachable',
      at: Date.now(),
      scope: 'unavailable',
      cause,
    };
  }

  if (typeof answer !== 'boolean') {
    return {
      reason:
        `the revocation registry answered with ${describeType(answer)} rather than a boolean; ` +
        'it must answer synchronously',
      at: Date.now(),
      scope: 'unavailable',
    };
  }

  if (!answer) {
    return undefined;
  }

  let reason: string | undefined;

  try {
    reason = cell.label === undefined ? undefined : registry.getReason?.(cell.label);
  } catch {
    // A registry that can say "revoked" but not why still said "revoked".
    reason = undefined;
  }

  return {
    reason: typeof reason === 'string' ? reason : 'revoked by the registry',
    at: Date.now(),
    scope: 'registry',
  };
}

/**
 * The revocation that refuses a read of these cells, or `undefined`: the first
 * cell's that has one, in the order the value adopted them. The gate asks the
 * same of each cell in turn, as each revocation guard's check.
 *
 * A definite revocation is latched onto the cell that produced it, so a value
 * that has once been refused stays refused even if the entry behind it is
 * pruned. An unreachable registry is not latched: it describes the store.
 */
export function revocationInForce(cells: readonly RevocationCell[]): RevocationRecord | undefined {
  for (const cell of cells) {
    const record = cellInForce(cell);

    if (record !== undefined) {
      return record;
    }
  }

  return undefined;
}

function cellInForce(cell: RevocationCell): RevocationRecord | undefined {
  if (cell.record !== undefined) {
    return cell.record;
  }

  // The generation is read per cell rather than once for a walk. A registry
  // consulted for an earlier cell is caller code, and it is free to revoke
  // something; a generation hoisted out of the walk would let a later cell
  // cache that stale number and skip the search that would have found it.
  const { lists } = cell;

  // Every guard is inline. A value that has looked once and was given no
  // registry leaves this check having compared two integers and called
  // nothing, which is what every read in a process that revokes nothing pays.
  if (lists !== undefined) {
    const { generation } = lists;

    if (cell.generation !== generation) {
      const listed = searchLists(cell, lists, generation);

      if (listed !== undefined) {
        cell.record = listed;
        return listed;
      }
    }
  }

  if (cell.registry !== undefined) {
    const external = registryRevocation(cell);

    if (external !== undefined) {
      if (external.scope !== 'unavailable') {
        cell.record = external;
      }

      return external;
    }
  }

  return undefined;
}

/**
 * The revocation an inspection can see.
 *
 * Inspection observes and does not decide: it never calls out to an external
 * registry, because a log line must not make a network call, and it never
 * latches, because a value that was only ever printed has not been used.
 */
export function observedRevocation(cells: readonly RevocationCell[]): RevocationRecord | undefined {
  for (const cell of cells) {
    if (cell.record !== undefined) {
      return cell.record;
    }

    const { lists } = cell;

    if (lists !== undefined && cell.generation !== lists.generation) {
      const listed = searchLists(cell, lists, lists.generation);

      if (listed !== undefined) {
        return listed;
      }
    }
  }

  return undefined;
}

/**
 * Revoke every cell a value shares, and report the record written, or
 * `undefined` when every one of them was already revoked.
 *
 * Revocation runs along derivation edges in both directions. A derivative
 * carries the material of the values it was built from, so a compromised
 * substring is a compromised secret, and refusing to revoke through the handle
 * a caller happens to be holding would fail open in exactly the incident this
 * feature exists for. That is the opposite of `renew()`, which refuses on a
 * derivative: refusing to extend a lifetime fails closed, refusing to end one
 * does not.
 */
function revokeCells(
  cells: readonly RevocationCell[],
  reason: string,
  scope: RevocationScope
): RevocationRecord | undefined {
  let written: RevocationRecord | undefined;

  for (const cell of cells) {
    if (cell.record !== undefined) {
      continue;
    }

    written ??= Object.freeze({ reason, at: Date.now(), scope });
    cell.record = written;
  }

  return written;
}

/** The audit record for a revocation that took effect. */
function revokeAuditDetails(record: RevocationRecord): RevokeAuditDetails {
  return Object.freeze({
    operation: 'revoke' as const,
    reason: record.reason,
    revokedAt: new Date(record.at).toISOString(),
    scope: record.scope,
  });
}

/**
 * The revocation kind. A revoked value is never sent, because reading it to
 * build the payload goes through the gate, which refuses it, so the kind drops
 * its guards from both sends: a registry is a live object in this process and
 * does not travel, and the receiving class's lists still apply to the copy.
 *
 * `revoked` and `revocationReason` exist so a payload assembled elsewhere can
 * tell the receiver not to use what it is sending, and they can only tighten:
 * there is no spelling of "not revoked", which is why `revoked: false` is
 * rejected rather than honoured. A reason without the flag is rejected too,
 * since it reads as a revocation that would silently not happen.
 *
 * Its `shape()` adds nothing. Every value of a class with this kind gets a
 * revocation guard all the same, which the class adds at construction rather
 * than through `shape()` so that a value with no options is not shaped for it.
 */
export const revocationKind: GuardKind = defineBuiltinKind(
  {
    kind: 'revocation',
    fields: ['revoked', 'revocationReason'],
    policyFields: [],
    shape: keepSpecs,
    encode: () => 'drop',
    decode: (wire) => {
      const flag = wire['revoked'];
      const reason = wire['revocationReason'];

      if (flag !== undefined && flag !== true) {
        throw new Error(
          'Invalid SerializedSensitiveString: revoked must be true or absent; ' +
            'there is no way to mark a value as not revoked'
        );
      }

      if (reason !== undefined && typeof reason !== 'string') {
        throw new Error('Invalid SerializedSensitiveString: revocationReason must be a string');
      }

      if (flag === undefined) {
        if (reason !== undefined) {
          throw new Error(
            'Invalid SerializedSensitiveString: revocationReason without revoked: true'
          );
        }

        return [];
      }

      return [wireRevokedSpec(reason ?? 'revoked by the sender')];
    },
  },
  REVOCATION_SPEC
);

// What an inspection reports: a revocation already latched or on a process
// list, never a registry's answer, which would be a network call per log line.
defineInspectMarker('revocation', (hooks) =>
  observedRevocation([hooks as RevocationHooks]) !== undefined ? ' REVOKED' : undefined
);

/** The cells of the revocation guards among these handles, in their order. */
export function revocationCellsOf(guards: readonly Guard[]): RevocationCell[] {
  const found: RevocationCell[] = [];

  for (const guard of guards) {
    // Only the package's guards can be of this kind; `defineGuard()` refuses it.
    if (guardKind(guard) === 'revocation') {
      const hooks = builtinHooksFor(guard) as RevocationHooks | undefined;

      if (hooks !== undefined) {
        found.push(hooks);
      }
    }
  }

  return found;
}

function cellsOfValue(value: Sensitive<SensitivityClass>): RevocationCell[] {
  return revocationCellsOf(guardsOf(value).map(({ guard }) => guard));
}

/**
 * Stop a value from being read, permanently, and every value it shares a
 * revocation cell with: the values it was derived from, and everything else
 * derived from those. Revokes nothing on a value of a class without the
 * revocation kind, which has no cell.
 *
 * Nothing may refuse a revocation, so no policy hook is consulted and the
 * audit record is reported after the fact, with anything the sink throws
 * swallowed: the value is already revoked, and a sink that fails must not
 * make it look as though the revocation did not happen. A second revocation
 * changes nothing and reports nothing.
 *
 * @throws TypeError If `reason` is not a string.
 */
export function revoke(
  value: Sensitive<SensitivityClass>,
  reason: string,
  ctx: RevealContext | undefined
): void {
  const why = requireReason(reason, 'revoke');
  const record = revokeCells(cellsOfValue(value), why, 'instance');

  if (record === undefined) {
    return;
  }

  // The context passed and no other: `SensitiveString.revoke()` fills a missing
  // one from the ambient store before calling here.
  try {
    ctx?.auditReveal?.(value, revokeAuditDetails(record), ctx);
  } catch {
    // Swallowed; see above.
  }
}

/**
 * The revocation in force on a value, or `undefined`. Latches what it finds and
 * consults a registry, so each question is a live one rather than a cached
 * answer.
 */
function revocationOf(value: Sensitive<SensitivityClass>): RevocationRecord | undefined {
  return revocationInForce(cellsOfValue(value));
}

/** Whether a value has been revoked, or its registry cannot be reached. */
export function isRevoked(value: Sensitive<SensitivityClass>): boolean {
  return revocationOf(value) !== undefined;
}

/** Why a value was revoked, or `undefined` when it was not. */
export function revocationReason(value: Sensitive<SensitivityClass>): string | undefined {
  return revocationOf(value)?.reason;
}

/** When a value was revoked, or `undefined` when it was not. */
export function revokedAt(value: Sensitive<SensitivityClass>): Date | undefined {
  const record = revocationOf(value);
  return record === undefined ? undefined : new Date(record.at);
}
