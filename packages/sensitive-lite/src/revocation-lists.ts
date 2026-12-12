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

/** One unit of a pattern's source, as far as backtracking is concerned. */
type PatternToken =
  | { readonly kind: 'atom' | 'open' | 'close' | 'alternation' | 'backreference' }
  | { readonly kind: 'quantifier'; readonly min: number; readonly max: number };

/**
 * Split a pattern's source into what the two checks below reason about.
 *
 * An escape, a character class and a group's prefix are each read as one unit,
 * so nothing inside them reads as a quantifier: `\{2}`, `[*+]`, the `?` of
 * `(?:`, and under the `u` or `v` flag the braces of `\u{61}` and `\p{L}`. A
 * class under `v` may nest. The `?` that makes a quantifier lazy belongs to
 * the quantifier. A `{` that does not begin a quantifier is a literal, which
 * JavaScript permits without `u`.
 */
function tokenizePattern(source: string, flags: string): PatternToken[] {
  const unicode = flags.includes('u') || flags.includes('v');
  const nestedClasses = flags.includes('v');
  const tokens: PatternToken[] = [];
  let index = 0;

  /** The index after the escape at `at`, inside a class or out of one. */
  const skipEscape = (at: number): number => {
    const next = source[at + 1];

    if (unicode && (next === 'u' || next === 'p' || next === 'P' || next === 'q')) {
      if (source[at + 2] === '{') {
        const close = source.indexOf('}', at + 3);
        return close < 0 ? source.length : close + 1;
      }
    }

    if (next === 'k' && source[at + 2] === '<') {
      const close = source.indexOf('>', at + 3);
      return close < 0 ? source.length : close + 1;
    }

    return at + 2;
  };

  while (index < source.length) {
    const char = source[index];

    if (char === '\\') {
      const next = source[index + 1] ?? '';
      // `\1` to `\9` and `\k<name>` match what a group captured, which no
      // bound on the number of choices describes.
      const backreference = /[1-9]/.test(next) || (next === 'k' && source[index + 2] === '<');
      tokens.push({ kind: backreference ? 'backreference' : 'atom' });
      index = skipEscape(index);
    } else if (char === '[') {
      let depth = 1;
      index++;

      while (index < source.length && depth > 0) {
        const inner = source[index];

        if (inner === '\\') {
          index = skipEscape(index);
          continue;
        }

        if (inner === '[' && nestedClasses) {
          depth++;
        } else if (inner === ']') {
          depth--;
        }

        index++;
      }

      tokens.push({ kind: 'atom' });
    } else if (char === '(') {
      tokens.push({ kind: 'open' });
      index = skipGroupPrefix(source, index) + 1;
    } else if (char === ')') {
      tokens.push({ kind: 'close' });
      index++;
    } else if (char === '|') {
      tokens.push({ kind: 'alternation' });
      index++;
    } else {
      const quantifier = readQuantifier(source, index);

      if (quantifier === undefined) {
        tokens.push({ kind: 'atom' });
        index++;
        continue;
      }

      tokens.push({ kind: 'quantifier', min: quantifier.min, max: quantifier.max });
      index = quantifier.end + 1;

      if (source[index] === '?') {
        index++;
      }
    }
  }

  return tokens;
}

/**
 * Read the quantifier at `index`, or `undefined` when there is none. `end` is
 * the index of its last character.
 */
function readQuantifier(
  source: string,
  index: number
): { min: number; max: number; end: number } | undefined {
  const char = source[index];

  if (char === '*') {
    return { min: 0, max: Infinity, end: index };
  }

  if (char === '+') {
    return { min: 1, max: Infinity, end: index };
  }

  if (char === '?') {
    return { min: 0, max: 1, end: index };
  }

  if (char !== '{') {
    return undefined;
  }

  const close = source.indexOf('}', index);

  if (close < 0) {
    return undefined;
  }

  const bounds = /^(\d+)(,(\d*))?$/.exec(source.slice(index + 1, close));

  if (bounds === null) {
    // Not a quantifier at all: a literal brace, which JavaScript permits.
    return undefined;
  }

  const [, minimum, comma, maximum] = bounds;
  const min = Number(minimum);
  const max = comma === undefined ? min : maximum === '' ? Infinity : Number(maximum);

  return { min, max, end: close };
}

/**
 * Move past `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`, and `(?<name>`.
 *
 * Returns the index of the last character of the prefix. Without this the `?`
 * of `(?:` reads as a quantifier and every non-capturing group looks
 * ambiguous.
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
 * Backtracking that arises between groups rather than inside one is what
 * {@link choiceBits} bounds.
 */
function nestsQuantifiers(tokens: readonly PatternToken[]): boolean {
  // One frame per open group, plus an implicit outermost frame for the pattern
  // itself. `ambiguous` records that the frame's body can match the same input
  // in more than one way, which is a quantifier or an alternation inside it.
  const stack: { ambiguous: boolean }[] = [{ ambiguous: false }];

  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    const frame = stack[stack.length - 1];

    if (token === undefined || frame === undefined) {
      return true;
    }

    if (token.kind === 'open') {
      stack.push({ ambiguous: false });
    } else if (token.kind === 'close') {
      if (stack.length === 1) {
        // Unbalanced source. The RegExp constructor accepted it, so this is a
        // shape the scanner does not model; refuse rather than guess.
        return true;
      }

      stack.pop();
      const parent = stack[stack.length - 1];

      if (parent === undefined) {
        return true;
      }

      const next = tokens[index + 1];

      if (next?.kind === 'quantifier') {
        if (next.max > 1 && frame.ambiguous) {
          return true;
        }

        // A repeated group is itself a repetition in whatever contains it.
        parent.ambiguous = true;
        index++;
      }

      // A group whose body is ambiguous makes its container ambiguous too, so
      // `((a+))+` is caught at the outer quantifier.
      parent.ambiguous ||= frame.ambiguous;
    } else if (token.kind === 'alternation' || token.kind === 'quantifier') {
      frame.ambiguous = true;
    }
  }

  return stack.length !== 1;
}

/**
 * The most backtracking a revocation pattern may allow, in bits: the log base
 * 2 of how many ways it may try to match one label.
 *
 * Choices in sequence multiply. An unbounded quantifier (`*`, `+`, `{n,}`)
 * chooses among up to as many lengths as a label has characters, which at
 * `MAX_LABEL_LENGTH` is 2^8; `?` chooses between two, a bounded range
 * `{n,m}` among m - n + 1, and an alternation among its branches. A fixed
 * count `{n}` chooses nothing. The budget is two unbounded quantifiers' worth,
 * so `/^svc-.*-prod-.*$/` fits and so does `/^https?:\/\/.*$/`, while three
 * unbounded quantifiers, or two with an optional between them, do not.
 * Measured against a label of 256 `a`, the patterns at the budget that
 * backtrack most took 40 to 100 ms per test (sixteen `a?`, one `.*` with
 * eight `a?` or eight `(a|)`); three unbounded quantifiers over overlapping
 * atoms took one to two seconds, and one `.*` with eight `a?` and another
 * `.*`, four.
 */
export const MAX_BACKTRACKING_BITS = 16;

/** The bits an unbounded quantifier costs: log2 of `MAX_LABEL_LENGTH`. */
const UNBOUNDED_BITS = 8;

/** A pattern's backtracking, in the bits {@link MAX_BACKTRACKING_BITS} bounds. */
function choiceBits(tokens: readonly PatternToken[]): number {
  // The alternations open in each enclosing group, and in the pattern itself.
  const alternations: number[] = [0];
  let bits = 0;

  const closeGroup = (): void => {
    const branches = (alternations.pop() ?? 0) + 1;
    bits += Math.log2(branches);
  };

  for (const token of tokens) {
    if (token.kind === 'open') {
      alternations.push(0);
    } else if (token.kind === 'close') {
      closeGroup();
    } else if (token.kind === 'alternation') {
      const last = alternations.length - 1;
      alternations[last] = (alternations[last] ?? 0) + 1;
    } else if (token.kind === 'quantifier') {
      bits += token.max === Infinity ? UNBOUNDED_BITS : Math.log2(token.max - token.min + 1);
    }
  }

  closeGroup();
  return bits;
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

  const tokens = tokenizePattern(compiled.source, compiled.flags);

  if (nestsQuantifiers(tokens)) {
    throw new TypeError(
      `${operation}: /${compiled.source}/ applies an unbounded quantifier to a group that ` +
        'can match the same input more than one way, which backtracks exponentially. ' +
        'Rewrite it without the nested quantifier.'
    );
  }

  if (tokens.some((token) => token.kind === 'backreference')) {
    throw new TypeError(
      `${operation}: /${compiled.source}/ uses a backreference, which can backtrack by a power ` +
        "of the label's length whatever its quantifiers. Match the text itself instead."
    );
  }

  const bits = choiceBits(tokens);

  // A hair over, so that log2 of a range adds up without a rounding refusal.
  if (bits > MAX_BACKTRACKING_BITS + 1e-9) {
    throw new TypeError(
      `${operation}: /${compiled.source}/ can try about 2^${Math.ceil(bits)} ways to match a ` +
        `label, and a pattern may try 2^${MAX_BACKTRACKING_BITS}: two unbounded quantifiers, ` +
        'or one and eight optional parts. Each unbounded quantifier counts 8, `?` 1, and a ' +
        'range or an alternation the log2 of its choices. Anchor the pattern or use literals ' +
        'instead.'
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
   *   not a string, if the pattern nests quantifiers, uses a backreference,
   *   or backtracks past {@link MAX_BACKTRACKING_BITS}.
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
