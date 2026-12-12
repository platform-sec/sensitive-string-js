/**
 * What the operation modules share: a read for disclosure, a read for a partial
 * query, and a derivation that keeps the source's state.
 *
 * The operations (`strings.ts`, `regex.ts`, `hashing.ts`, `masking.ts`) are
 * functions of a value rather than members of `Sensitive`, so a value carries
 * none of them and a module that imports none of them loads none of them. Each
 * still needs two things ordinary callers must not have, a gated raw read and
 * derivation, and reaches them through the `@internal` bindings the class
 * assigns from its static block. This module is internal too: `index.ts` does
 * not export it, and no `exports` entry will.
 *
 * @internal
 */

import { registerLibraryFile } from './library-files.js';
import { ownedField } from './own-property.js';
import type { RevealContext, SensitivityClass } from './types.js';
import {
  deriveSensitiveString,
  livePolicyOf,
  readExposed,
  type Sensitive,
} from './sensitive-string.js';

// Its helpers run between an operation and the gate, so a stack development
// mode captures drops their frames along with the gate's.
registerLibraryFile();

/**
 * Read the value, apply `fn`, and return the result as a value of the
 * same class and label that keeps every constraint of its source.
 */
export function transform<C extends SensitivityClass>(
  value: Sensitive<C>,
  fn: (raw: string) => string,
  ctx: RevealContext | undefined
): Sensitive<C> {
  const raw = readExposed(value, ctx);
  return deriveSensitiveString(fn(raw), value.klass, value.label, [value]);
}

/**
 * A part of the value read through `value`'s gate already, as a value of the
 * same class under `label`, which defaults to the source's.
 */
export function derivePart<C extends SensitivityClass>(
  value: Sensitive<C>,
  part: string,
  label: string | undefined = value.label
): Sensitive<C> {
  return deriveSensitiveString(part, value.klass, label, [value]);
}

/**
 * Read the raw value for a partial query after enforcing the class policy.
 *
 * Partial queries are refused for `credential` by default: a caller choosing
 * the question can ask it one character at a time.
 */
export function readPartialQuery(
  value: Sensitive<SensitivityClass>,
  ctx: RevealContext | undefined
): string {
  const allowPartialQueries =
    ownedField(livePolicyOf(value), 'allowPartialQueries') ?? value.klass === 'sensitive';

  if (!allowPartialQueries) {
    throw new Error(`Partial queries are not allowed for sensitivity class '${value.klass}'`);
  }

  return readExposed(value, ctx);
}
