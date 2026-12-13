/**
 * Regular-expression operations on a protected value, as functions of the value.
 *
 * Each reads the value through the whole gate under the context it is passed
 * and no other, and every match it returns is protected, as a value of the
 * same bound class that keeps every constraint of its source. `SensitiveString`
 * has each of them as a member, which fills a missing context from the ambient
 * one; a class from `createSensitive()` has them here.
 *
 * Every pattern is copied before it meets the value (`regexp.ts`), so a RegExp
 * subclass or an overridden `exec` never receives it. `test` and `search` are
 * partial queries, refused for `credential` by default, because a pattern the
 * caller chooses is a content oracle. So are `match`, `matchGroups` and
 * `matchAll`, whose `null` or empty answer tells a match from none, and they
 * are refused on the same terms. Native match metadata such as `input` is
 * never returned: it holds the complete raw value.
 *
 * `testPattern`, `searchPattern` and `matchPattern` are `test`, `search` and
 * `match` as `SensitiveString` members, renamed so an import never meets the
 * test runner's global `test`. They audit and refuse under the operation's
 * name, `test`, `search` and `match`, as the members do.
 */

import { registerLibraryFile } from './library-files.js';
import { derivePart, readPartialQuery } from './operations.js';
import { snapshotRegExp } from './regexp.js';
import { refuseLongLabel, type Sensitive } from './sensitive-string.js';
import type { RevealContext, SensitivityClass } from './types.js';

// These run between the caller and the gate, so a stack development mode
// captures drops their frames along with the gate's.
registerLibraryFile();

/**
 * Whether a regular expression matches the value.
 *
 * Regex tests are partial queries and are disabled for credentials by default
 * because caller-controlled patterns can form a powerful content oracle.
 *
 * @param value - The value to read.
 * @param pattern - Regular expression to test.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function testPattern(
  value: Sensitive<SensitivityClass>,
  pattern: RegExp,
  ctx: RevealContext | undefined
): boolean {
  const regex = snapshotRegExp(pattern, 'test');
  return regex.test(readPartialQuery(value, ctx));
}

/**
 * The index of the first regular-expression match.
 *
 * This is a partial query and is disabled for credentials by default.
 *
 * @param value - The value to read.
 * @param pattern - Regular expression to search for.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function searchPattern(
  value: Sensitive<SensitivityClass>,
  pattern: RegExp,
  ctx: RevealContext | undefined
): number {
  const regex = snapshotRegExp(pattern, 'search');
  return readPartialQuery(value, ctx).search(regex);
}

/**
 * Regular-expression matches as protected values.
 *
 * Unmatched optional captures are omitted.
 *
 * @param value - The value to read.
 * @param pattern - Regular expression to match.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function matchPattern<C extends SensitivityClass>(
  value: Sensitive<C>,
  pattern: RegExp,
  ctx: RevealContext | undefined
): Sensitive<C>[] | null {
  const regex = snapshotRegExp(pattern, 'match');
  const matches = readPartialQuery(value, ctx).match(regex);

  if (matches === null) {
    return null;
  }

  return matches
    .filter((part): part is string => part !== undefined)
    .map((part) => derivePart(value, part));
}

/**
 * Named regular-expression groups as protected values, each labelled
 * `label:group`, or `group` when the value has no label.
 *
 * A successful match without named groups returns an empty, null-prototype
 * object. Named groups that did not participate in the match are omitted.
 *
 * @param value - The value to read.
 * @param pattern - Regular expression containing optional named groups.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function matchGroups<C extends SensitivityClass>(
  value: Sensitive<C>,
  pattern: RegExp,
  ctx: RevealContext | undefined
): Record<string, Sensitive<C>> | null {
  const regex = snapshotRegExp(pattern, 'matchGroups');

  if (value.label !== undefined) {
    // Every group the pattern names, matched or not: an alternation with an
    // empty branch matches the empty string with each group undefined.
    const names = Object.keys(
      new RegExp(`(?:${regex.source})|`, regex.flags.replace(/[gy]/g, '')).exec('')?.groups ?? {}
    );
    const longest = names.reduce((a, b) => (b.length > a.length ? b : a), '');
    if (names.length > 0) {
      refuseLongLabel(`${value.label}:${longest}`, 'matchGroups');
    }
  }

  const found = regex.exec(readPartialQuery(value, ctx));

  if (found === null) {
    return null;
  }

  const groups = Object.create(null) as Record<string, Sensitive<C>>;

  for (const [group, part] of Object.entries(found.groups ?? {})) {
    if (part === undefined) {
      continue;
    }

    const label = value.label !== undefined ? `${value.label}:${group}` : group;
    Object.defineProperty(groups, group, {
      value: derivePart(value, part, label),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }

  return groups;
}

/**
 * Every regular-expression match, as an iterator of protected arrays.
 *
 * The pattern must have the global (`g`) flag, matching native String.matchAll
 * requirements. The value is read once, when this is called; each match is
 * protected as the iterator reaches it.
 *
 * @param value - The value to read.
 * @param pattern - Global regular expression to match.
 * @param ctx - Reveal context for authorization and auditing.
 */
export function matchAll<C extends SensitivityClass>(
  value: Sensitive<C>,
  pattern: RegExp,
  ctx: RevealContext | undefined
): IterableIterator<Sensitive<C>[]> {
  const regex = snapshotRegExp(pattern, 'matchAll');

  if (!regex.global) {
    throw new TypeError('matchAll requires a global regular expression');
  }

  const matches = readPartialQuery(value, ctx).matchAll(regex);
  const protect = (found: RegExpMatchArray): Sensitive<C>[] =>
    found
      .filter((part): part is string => part !== undefined)
      .map((part) => derivePart(value, part));

  return (function* protectedMatches(): IterableIterator<Sensitive<C>[]> {
    for (const found of matches) {
      yield protect(found);
    }
  })();
}
