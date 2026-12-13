/**
 * String operations on a protected value, as functions of the value.
 *
 * Each reads the value through the whole gate (the class policy, every guard,
 * the audit hook and the budget) under the context it is passed and no other,
 * and each that returns a string returns it protected, as a value of the same
 * bound class that keeps every constraint of its source: its deadline, its
 * budget, its revocation, its destinations and its sealing. `SensitiveString`
 * has each of them as a member, which fills a missing context from the ambient
 * one; a class from `createSensitive()` has them here.
 *
 * The queries (`startsWith`, `endsWith`, `includes`, `indexOf`, `lastIndexOf`)
 * are partial queries, refused for `credential` by default because a caller
 * choosing the question can learn the value one character at a time. `split`,
 * `replace` and `replaceAll` are refused on the same terms, whatever the
 * separator or search value: the number of parts, or the length of a value
 * with a guess replaced by nothing, is the same answer. `substring()` and
 * `equals()` together still confirm a guessed prefix, which is what comparing
 * a credential is for.
 */

import { registerLibraryFile } from './library-files.js';
import { derivePart, readPartialQuery, transform } from './operations.js';
import { defaultCombineClasses } from './default-policies.js';
import { snapshotRegExp } from './regexp.js';
import {
  classPolicyOf,
  deriveSensitiveString,
  livePolicyOf,
  readExposed,
  requireOneBinding,
  Sensitive,
  isSensitiveValue,
  refuseLongLabel,
} from './sensitive-string.js';
import type { RevealContext, SensitivityClass } from './types.js';

// These run between the caller and the gate, so a stack development mode
// captures drops their frames along with the gate's.
registerLibraryFile();

/**
 * A substring, preserving sensitivity class and label.
 *
 * @param value - The value to read.
 * @param start - Start index.
 * @param end - Optional end index.
 * @param ctx - Reveal context for authorization and auditing.
 * @throws If policy checking fails (e.g., context required but not provided).
 */
export function substring<C extends SensitivityClass>(
  value: Sensitive<C>,
  start: number,
  end: number | undefined,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.substring(start, end), ctx);
}

/**
 * A section of the value, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param start - Zero-based start index. Negative indices count from the end.
 * @param end - Optional exclusive end index.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function slice<C extends SensitivityClass>(
  value: Sensitive<C>,
  start: number | undefined,
  end: number | undefined,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.slice(start, end), ctx);
}

/**
 * The value without whitespace at either end, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function trim<C extends SensitivityClass>(
  value: Sensitive<C>,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.trim(), ctx);
}

/**
 * The value without leading whitespace, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function trimStart<C extends SensitivityClass>(
  value: Sensitive<C>,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.trimStart(), ctx);
}

/**
 * The value without trailing whitespace, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function trimEnd<C extends SensitivityClass>(
  value: Sensitive<C>,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.trimEnd(), ctx);
}

/**
 * The value in lowercase, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function toLowerCase<C extends SensitivityClass>(
  value: Sensitive<C>,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.toLowerCase(), ctx);
}

/**
 * The value in uppercase, preserving sensitivity and label.
 *
 * @param value - The value to read.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function toUpperCase<C extends SensitivityClass>(
  value: Sensitive<C>,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.toUpperCase(), ctx);
}

/**
 * The value padded at the start to a target length.
 *
 * @param value - The value to read.
 * @param targetLength - Desired result length.
 * @param padString - String used for padding.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function padStart<C extends SensitivityClass>(
  value: Sensitive<C>,
  targetLength: number,
  padString: string | undefined,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.padStart(targetLength, padString), ctx);
}

/**
 * The value padded at the end to a target length.
 *
 * @param value - The value to read.
 * @param targetLength - Desired result length.
 * @param padString - String used for padding.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function padEnd<C extends SensitivityClass>(
  value: Sensitive<C>,
  targetLength: number,
  padString: string | undefined,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.padEnd(targetLength, padString), ctx);
}

/**
 * The character at an index, as a protected value.
 *
 * An out-of-range index returns a protected empty string, matching String.charAt().
 *
 * @param value - The value to read.
 * @param index - Zero-based character index.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function charAt<C extends SensitivityClass>(
  value: Sensitive<C>,
  index: number,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, (raw) => raw.charAt(index), ctx);
}

/**
 * The character at an index, as a protected value.
 *
 * @param value - The value to read.
 * @param index - Character index. Negative indices count from the end.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function at<C extends SensitivityClass>(
  value: Sensitive<C>,
  index: number,
  ctx: RevealContext | undefined
): Sensitive<C> | undefined {
  const part = readExposed(value, ctx).at(index);
  return part === undefined ? undefined : derivePart(value, part);
}

/**
 * Whether the value begins with a string.
 *
 * Partial queries are disabled for credentials by default because their
 * results can be used as a character-by-character oracle.
 *
 * @param value - The value to read.
 * @param searchString - Prefix to find.
 * @param position - Position at which to begin searching.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function startsWith(
  value: Sensitive<SensitivityClass>,
  searchString: string,
  position: number | undefined,
  ctx: RevealContext | undefined
): boolean {
  return readPartialQuery(value, ctx).startsWith(searchString, position);
}

/**
 * Whether the value ends with a string.
 *
 * @param value - The value to read.
 * @param searchString - Suffix to find.
 * @param endPosition - End position to use for the search.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function endsWith(
  value: Sensitive<SensitivityClass>,
  searchString: string,
  endPosition: number | undefined,
  ctx: RevealContext | undefined
): boolean {
  return readPartialQuery(value, ctx).endsWith(searchString, endPosition);
}

/**
 * Whether the value contains a string.
 *
 * @param value - The value to read.
 * @param searchString - String to find.
 * @param position - Position at which to begin searching.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function includes(
  value: Sensitive<SensitivityClass>,
  searchString: string,
  position: number | undefined,
  ctx: RevealContext | undefined
): boolean {
  return readPartialQuery(value, ctx).includes(searchString, position);
}

/**
 * The first index of a string in the value.
 *
 * @param value - The value to read.
 * @param searchString - String to find.
 * @param position - Position at which to begin searching.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function indexOf(
  value: Sensitive<SensitivityClass>,
  searchString: string,
  position: number | undefined,
  ctx: RevealContext | undefined
): number {
  return readPartialQuery(value, ctx).indexOf(searchString, position);
}

/**
 * The last index of a string in the value.
 *
 * @param value - The value to read.
 * @param searchString - String to find.
 * @param position - Position at which to begin searching backward.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function lastIndexOf(
  value: Sensitive<SensitivityClass>,
  searchString: string,
  position: number | undefined,
  ctx: RevealContext | undefined
): number {
  return readPartialQuery(value, ctx).lastIndexOf(searchString, position);
}

/**
 * The value split into protected parts.
 *
 * @param value - The value to read.
 * @param separator - String or regular expression used to divide the value.
 * @param limit - Maximum number of results.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function split<C extends SensitivityClass>(
  value: Sensitive<C>,
  separator: string | RegExp,
  limit: number | undefined,
  ctx: RevealContext | undefined
): Sensitive<C>[] {
  const safeSeparator =
    typeof separator === 'string' ? separator : snapshotRegExp(separator, 'split');
  return readPartialQuery(value, ctx)
    .split(safeSeparator, limit)
    .map((part) => derivePart(value, part));
}

/**
 * The value with the first matching string, or the matches a regular
 * expression selects, replaced.
 *
 * Replacement callbacks are intentionally unsupported because they receive raw
 * matched content.
 *
 * @param value - The value to read.
 * @param searchValue - String or regular expression to replace.
 * @param replaceValue - String replacement pattern.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function replace<C extends SensitivityClass>(
  value: Sensitive<C>,
  searchValue: string | RegExp,
  replaceValue: string,
  ctx: RevealContext | undefined
): Sensitive<C> {
  if (typeof replaceValue !== 'string') {
    throw new TypeError('SensitiveString replacement value must be a string');
  }

  const safeSearchValue =
    typeof searchValue === 'string' ? searchValue : snapshotRegExp(searchValue, 'replace');
  return derivePart(value, readPartialQuery(value, ctx).replace(safeSearchValue, replaceValue));
}

/**
 * The value with every matching string or regular-expression match replaced.
 *
 * Replacement callbacks are intentionally unsupported because they receive raw
 * matched content.
 *
 * @param value - The value to read.
 * @param searchValue - String or global regular expression to replace.
 * @param replaceValue - String replacement pattern.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function replaceAll<C extends SensitivityClass>(
  value: Sensitive<C>,
  searchValue: string | RegExp,
  replaceValue: string,
  ctx: RevealContext | undefined
): Sensitive<C> {
  if (typeof replaceValue !== 'string') {
    throw new TypeError('SensitiveString replacement value must be a string');
  }

  const safeSearchValue =
    typeof searchValue === 'string' ? searchValue : snapshotRegExp(searchValue, 'replaceAll');

  if (safeSearchValue instanceof RegExp && !safeSearchValue.global) {
    throw new TypeError('replaceAll requires a global regular expression');
  }

  return derivePart(value, readPartialQuery(value, ctx).replaceAll(safeSearchValue, replaceValue));
}

/**
 * The value followed by another string or protected value.
 *
 * Takes the most restrictive sensitivity class of the two, decided by the first
 * operand's policy. Labels are combined with a '/' separator. Two values bound
 * by different factories are refused before either is read.
 *
 * @param value - The value to read first.
 * @param other - The value to append.
 * @param ctx - Reveal context for authorization and auditing, for both reads.
 */
export function concat<D extends SensitivityClass>(
  value: Sensitive<SensitivityClass>,
  other: string | Sensitive<D>,
  ctx: RevealContext | undefined
): Sensitive<SensitivityClass> {
  if (isSensitiveValue(other, 'concat')) {
    requireOneBinding([value, other]);
  }

  const otherLabel = other instanceof Sensitive ? other.label : undefined;
  const combinedLabel =
    value.label && otherLabel ? `${value.label}/${otherLabel}` : (value.label ?? otherLabel);
  refuseLongLabel(combinedLabel, 'concat');

  const raw = readExposed(value, ctx);
  const rawOther = other instanceof Sensitive ? readExposed(other, ctx) : other;
  const otherClass: SensitivityClass = other instanceof Sensitive ? other.klass : 'sensitive';

  const policy = livePolicyOf(value);
  const combinedClass = policy.combineClasses
    ? policy.combineClasses(value.klass, otherClass)
    : defaultCombineClasses(value.klass, otherClass);

  const sources: Sensitive<SensitivityClass>[] =
    other instanceof Sensitive ? [value, other] : [value];

  return deriveSensitiveString(raw + rawOther, combinedClass, combinedLabel, sources);
}

/**
 * A new value from a function of the raw value, preserving class and label.
 * The function receives the raw value.
 *
 * @param value - The value to read.
 * @param fn - Transformation function.
 * @param ctx - Reveal context for authorization and auditing.
 * @returns A new value holding `fn`'s result, of the same class and label.
 * @throws If policy checking fails (e.g., context required but not provided).
 */
export function map<C extends SensitivityClass>(
  value: Sensitive<C>,
  fn: (value: string) => string,
  ctx: RevealContext | undefined
): Sensitive<C> {
  return transform(value, fn, ctx);
}

/**
 * The same value under a different sensitivity class and/or label.
 *
 * @param value - The value to read.
 * @param newKlass - The new sensitivity class.
 * @param newLabel - Optional new label; `undefined` keeps the existing one.
 * @param ctx - Reveal context for authorization and auditing.
 * @returns A new value of the new class.
 * @throws If policy checking fails (e.g., context required but not provided).
 *
 * @remarks
 * Use with caution: this bypasses the automatic class escalation logic.
 */
export function reclassify<D extends SensitivityClass>(
  value: Sensitive<SensitivityClass>,
  newKlass: D,
  newLabel: string | undefined,
  ctx: RevealContext | undefined
): Sensitive<D> {
  // Before the read, so a class with no policy is not refused after the value
  // was audited and charged.
  classPolicyOf(value, newKlass);
  const raw = readExposed(value, ctx);
  return deriveSensitiveString(raw, newKlass, newLabel ?? value.label, [value]);
}
