/**
 * Label and pattern revocation lists, as an object a class is given rather than
 * as state of the process.
 *
 * This module is apart from `revocation.ts` so the factory can check its
 * `revocations` option without loading the guard, the kind or the
 * process-global lists.
 */

import { snapshotStatelessRegExp } from './regexp.js';
import type { RevocationScope } from './types.js';

/**
 * Describe a rejected option without disclosing it.
 */
export function describeType(value: unknown): string {
  return value === null ? 'null' : typeof value;
}

/**
 * Why a value is refused, and where the refusal came from.
 *
 * `at` is epoch milliseconds rather than a Date, so a record can be shared and
 * cannot be moved by whoever reads it.
 */
export interface RevocationRecord {
  readonly reason: string;
  readonly at: number;
  readonly scope: RevocationScope;
  /** What an unreachable registry threw, for a record of scope `'unavailable'`. */
  readonly cause?: unknown;
}

export function requireLabel(value: unknown, operation: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${operation}: label must be a string, received ${describeType(value)}`);
  }

  if (value.length === 0) {
    throw new RangeError(
      `${operation}: label must not be empty; a value with no label cannot be revoked by label`
    );
  }

  return value;
}

export function requireReason(value: unknown, operation: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${operation}: reason must be a string, received ${describeType(value)}`);
  }

  return value;
}

/**
 * Read the quantifier at `index`, or `undefined` when there is none.
 *
 * `unbounded` marks the quantifiers that admit more than one repetition, which
 * are the ones that turn an ambiguous group into exponential backtracking. `?`
 * is a quantifier but not an unbounded one: it admits a single repetition and
 * cannot multiply the work inside the group it follows.
 */
function readQuantifier(
  source: string,
  index: number
): { unbounded: boolean; end: number } | undefined {
  const char = source[index];

  if (char === '*' || char === '+') {
    return { unbounded: true, end: index };
  }

  if (char === '?') {
    return { unbounded: false, end: index };
  }

  if (char !== '{') {
    return undefined;
  }

  const close = source.indexOf('}', index);

  if (close < 0) {
    return undefined;
  }

  const body = source.slice(index + 1, close);
  const bounds = /^(\d+)(,(\d*))?$/.exec(body);

  if (bounds === null) {
    // Not a quantifier at all: a literal brace, which JavaScript permits.
    return undefined;
  }

  const [, minimum, comma, maximum] = bounds;
  const upper = comma === undefined ? Number(minimum) : maximum === '' ? Infinity : Number(maximum);

  return { unbounded: upper > 1, end: close };
}

/**
 * Whether a pattern applies a quantifier admitting more than one repetition
 * (`*`, `+`, or a `{...}` form whose upper bound is above one) to a group that
 * can already match the same input more than one way.
 *
 * This is the nested-quantifier heuristic, and it is deliberately strict: it
 * rejects `(a+)+`, `(a*)*`, `(a|b)+`, and anything that nests them, including
 * shapes that happen to be safe because their alternatives are disjoint. A
 * pattern kept in a revocation list is tested against every label a value
 * carries, on a thread that cannot be interrupted, so a false rejection with a
 * message and an easy rewrite is the right trade against a pattern that hangs
 * the process on the first read after somebody revokes something.
 *
 * It is a heuristic and not a decision procedure. It says nothing about
 * backtracking that arises between groups rather than inside one.
 */
function nestsQuantifiers(source: string): boolean {
  // One frame per open group, plus an implicit outermost frame for the pattern
  // itself. `ambiguous` records that the frame's body can match the same input
  // in more than one way, which is a quantifier or an alternation inside it.
  const stack: { ambiguous: boolean }[] = [{ ambiguous: false }];
  let inClass = false;

  for (let index = 0; index < source.length; index++) {
    const char = source[index];

    if (char === '\\') {
      index++;
      continue;
    }

    if (inClass) {
      if (char === ']') {
        inClass = false;
      }
      continue;
    }

    if (char === '[') {
      inClass = true;
      continue;
    }

    const frame = stack[stack.length - 1];

    if (frame === undefined) {
      // Unbalanced source. The RegExp constructor already accepted it, so this
      // is a shape the scanner does not model; refuse rather than guess.
      return true;
    }

    if (char === '(') {
      stack.push({ ambiguous: false });
      index = skipGroupPrefix(source, index);
      continue;
    }

    if (char === ')') {
      if (stack.length === 1) {
        return true;
      }

      stack.pop();
      const parent = stack[stack.length - 1];

      if (parent === undefined) {
        return true;
      }

      const quantifier = readQuantifier(source, index + 1);

      if (quantifier !== undefined) {
        if (quantifier.unbounded && frame.ambiguous) {
          return true;
        }

        // A repeated group is itself a repetition in whatever contains it.
        parent.ambiguous = true;
        index = quantifier.end;
      }

      // A group whose body is ambiguous makes its container ambiguous too, so
      // `((a+))+` is caught at the outer quantifier.
      parent.ambiguous ||= frame.ambiguous;
      continue;
    }

    if (char === '|') {
      frame.ambiguous = true;
      continue;
    }

    const quantifier = readQuantifier(source, index);

    if (quantifier !== undefined) {
      frame.ambiguous = true;
      index = quantifier.end;
    }
  }

  return false;
}

/**
 * How many quantifiers admitting more than one repetition a pattern applies,
 * anywhere in it.
 *
 * The nested-quantifier check misses backtracking between groups: repeating
 * quantifiers in sequence over overlapping atoms, `/.*a.*a.*b/` or
 * `/\w+\d+\w+$/`, cost a power of the label's length, one power per
 * quantifier. Measured against a label of the longest length a value may carry
 * (`MAX_LABEL_LENGTH`), three took one to two seconds and two about 20 ms, so a
 * pattern may hold two.
 */
export const MAX_REPEATING_QUANTIFIERS = 2;

function countRepeatingQuantifiers(source: string): number {
  let count = 0;
  let inClass = false;

  for (let index = 0; index < source.length; index++) {
    const char = source[index];

    if (char === '\\') {
      index++;
      continue;
    }

    if (inClass) {
      if (char === ']') {
        inClass = false;
      }
      continue;
    }

    if (char === '[') {
      inClass = true;
      continue;
    }

    if (char === '(') {
      index = skipGroupPrefix(source, index);
      continue;
    }

    const quantifier = readQuantifier(source, index);

    if (quantifier !== undefined) {
      if (quantifier.unbounded) {
        count++;
      }
      index = quantifier.end;
    }
  }

  return count;
}

/**
 * Move past `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`, and `(?<name>`.
 *
 * Returns the index of the last character of the prefix, which the scanner's
 * own increment steps off. Without this the `?` of `(?:` reads as a quantifier
 * and every non-capturing group looks ambiguous.
 */
function skipGroupPrefix(source: string, open: number): number {
  if (source[open + 1] !== '?') {
    return open;
  }

  const marker = source[open + 2];

  if (marker !== '<') {
    // (?: (?= (?!
    return open + 2;
  }

  if (source[open + 3] === '=' || source[open + 3] === '!') {
    return open + 3;
  }

  const close = source.indexOf('>', open + 3);
  return close < 0 ? open + 2 : close;
}

/**
 * The state of one set of lists, shared by reference between a `Revocations`
 * and every revocation cell of a class given it.
 *
 * `generation` increments on every change. A value that has already looked and
 * found nothing compares one integer instead of searching again, which is what
 * the overwhelming majority of reads in a process that never revokes anything
 * pay for this feature.
 *
 * @internal
 */
export interface RevocationLists {
  readonly labels: Map<string, RevocationRecord>;
  readonly patterns: { readonly pattern: RegExp; readonly record: RevocationRecord }[];
  generation: number;
}

/** Fresh, empty lists. @internal */
export function emptyLists(): RevocationLists {
  return { labels: new Map(), patterns: [], generation: 0 };
}

/**
 * Revoke a label in `lists`. The first revocation of a label wins: a second
 * call leaves the original reason and timestamp in place.
 *
 * @internal
 */
export function revokeLabel(
  lists: RevocationLists,
  label: unknown,
  reason: unknown,
  operation: string
): void {
  const key = requireLabel(label, operation);
  const why = requireReason(reason, operation);

  if (lists.labels.has(key)) {
    return;
  }

  lists.labels.set(key, Object.freeze({ reason: why, at: Date.now(), scope: 'label' }));
  lists.generation++;
}

/**
 * Revoke a pattern in `lists`, copied out of the caller's RegExp without `g`
 * and `y`.
 *
 * @internal
 */
export function revokePattern(
  lists: RevocationLists,
  pattern: RegExp,
  reason: unknown,
  operation: string
): void {
  const why = requireReason(reason, operation);
  const compiled = snapshotStatelessRegExp(pattern, operation);

  if (nestsQuantifiers(compiled.source)) {
    throw new TypeError(
      `${operation}: /${compiled.source}/ applies an unbounded quantifier to a group that ` +
        'can match the same input more than one way, which backtracks exponentially. ' +
        'Rewrite it without the nested quantifier.'
    );
  }

  const repeating = countRepeatingQuantifiers(compiled.source);

  if (repeating > MAX_REPEATING_QUANTIFIERS) {
    throw new TypeError(
      `${operation}: /${compiled.source}/ applies ${repeating} repeating quantifiers, and a ` +
        `pattern may apply ${MAX_REPEATING_QUANTIFIERS}: in sequence over overlapping input they ` +
        "backtrack by a power of the label's length. Anchor the pattern or use literals instead."
    );
  }

  lists.patterns.push({
    pattern: compiled,
    record: Object.freeze({ reason: why, at: Date.now(), scope: 'pattern' }),
  });
  lists.generation++;
}

/**
 * Drop the entries of `lists` recorded before a cutoff, and report how many.
 *
 * @internal
 */
export function pruneLists(
  lists: RevocationLists,
  olderThan: Date | number,
  operation: string
): number {
  const cutoff = typeof olderThan === 'number' ? olderThan : olderThan.getTime();

  if (!Number.isFinite(cutoff)) {
    throw new RangeError(`${operation}: olderThan must be a valid Date or a finite number`);
  }

  let dropped = 0;

  for (const [label, record] of lists.labels) {
    if (record.at < cutoff) {
      lists.labels.delete(label);
      dropped++;
    }
  }

  for (let index = lists.patterns.length - 1; index >= 0; index--) {
    const entry = lists.patterns[index];

    if (entry !== undefined && entry.record.at < cutoff) {
      lists.patterns.splice(index, 1);
      dropped++;
    }
  }

  if (dropped > 0) {
    lists.generation++;
  }

  return dropped;
}

/** How many entries `lists` holds. @internal */
export function countLists(lists: RevocationLists): { labels: number; patterns: number } {
  return { labels: lists.labels.size, patterns: lists.patterns.length };
}

// The lists a new `Revocations` adopts instead of making its own, set only for
// the length of `adoptLists()`.
let adopting: RevocationLists | undefined;

let listsOf: (revocations: Revocations) => RevocationLists;
let isRevocations: (value: unknown) => value is Revocations;

/**
 * Label and pattern revocation lists for the classes given them, which a class
 * from `createSensitive()` or `bindSensitive()` reads through its
 * `revocations` option.
 *
 * Every value of such a class is refused once its construction label is
 * revoked here, or matches a pattern revoked here, and so is everything derived
 * from it. A value of a class not given these lists is not reached by them,
 * whatever label it has: the process-global `revokeByLabel()` and
 * `revokeByPattern()` write `processRevocations`, which only `SensitiveString`
 * and the classes given it read.
 *
 * The lists hold strong references and grow until pruned, and they protect
 * against a stale secret and a misconfiguration, not against code already
 * executing in the process: whoever holds this object can revoke and prune.
 *
 * @example
 * ```ts
 * const revocations = new Revocations();
 * const Token = createSensitive({ kinds: [revocationGuardKind], revocations });
 * const token = new Token(raw, 'credential', 'api_key');
 * revocations.revokeByLabel('api_key', 'rotated');
 * token.reveal(ctx); // throws RevokedSensitiveValueError
 * ```
 */
export class Revocations {
  readonly #lists: RevocationLists;

  constructor() {
    this.#lists = adopting ?? emptyLists();
    adopting = undefined;
  }

  /**
   * Revoke every value constructed under a label, for the classes given these
   * lists. The first revocation of a label wins.
   *
   * @throws TypeError If `label` or `reason` is not a string.
   * @throws RangeError If `label` is empty.
   */
  revokeByLabel(label: string, reason: string): void {
    revokeLabel(this.#lists, label, reason, 'revokeByLabel');
  }

  /**
   * Revoke every value whose construction label matches a pattern, for the
   * classes given these lists. The pattern is copied without `g` and `y`.
   *
   * @throws TypeError If `pattern` is not a regular expression, if `reason` is
   *   not a string, if the pattern nests quantifiers, or if it applies more
   *   than {@link MAX_REPEATING_QUANTIFIERS} quantifiers that repeat.
   */
  revokeByPattern(pattern: RegExp, reason: string): void {
    revokePattern(this.#lists, pattern, reason, 'revokeByPattern');
  }

  /**
   * Drop the entries recorded before a cutoff, and report how many. Safe only
   * once nothing that could match is still reachable; a value already refused
   * stays refused, because the refusal is latched onto it.
   *
   * @throws RangeError If `olderThan` is not a valid Date or a finite number.
   */
  prune(olderThan: Date | number): number {
    return pruneLists(this.#lists, olderThan, 'prune');
  }

  /** How many label and pattern revocations these lists hold. */
  count(): { labels: number; patterns: number } {
    return countLists(this.#lists);
  }

  static {
    listsOf = (revocations) => revocations.#lists;
    isRevocations = (value): value is Revocations =>
      typeof value === 'object' && value !== null && #lists in value;
  }
}

/**
 * A `Revocations` over lists that already exist: the process-global ones,
 * for `processRevocations`.
 *
 * @internal
 */
export function adoptLists(lists: RevocationLists): Revocations {
  adopting = lists;

  try {
    return new Revocations();
  } finally {
    adopting = undefined;
  }
}

/**
 * A class's `revocations` option as its binding holds it: the lists, or
 * `undefined` for a class given none.
 *
 * @throws TypeError For anything but a `Revocations`, and for lists given to a
 *   class without `revocationGuardKind`, whose values have no revocation guard to
 *   read them.
 * @internal
 */
export function compileRevocations(
  given: unknown,
  kinds: ReadonlyMap<string, unknown>,
  who: string
): RevocationLists | undefined {
  if (given === undefined) {
    return undefined;
  }

  if (!isRevocations(given)) {
    throw new TypeError(
      `${who}: revocations must be a Revocations, received ${describeType(given)}`
    );
  }

  if (!kinds.has('revocation')) {
    throw new TypeError(
      `${who}: revocations needs revocationGuardKind among the kinds; without it no value ` +
        'of the class has a revocation guard to read them'
    );
  }

  return listsOf(given);
}
