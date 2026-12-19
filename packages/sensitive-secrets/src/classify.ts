import { ownOptions } from '@platform-sec/sensitive-string-core';
import { compileClassification } from '@platform-sec/sensitive-string-core/classification';
import type {
  ClassificationSpec,
  CompiledClassification,
  FieldClass,
} from '@platform-sec/sensitive-string-core/classification';

import type { GetAllOptions, GetJsonOptions, FieldMap } from './types.js';

/**
 * The fallback policy this layer applies over core's spec and matcher.
 *
 * `core` holds the type and the precedence only. The policy lives here because
 * this package requires an explicit fallback for a discovered key set and the
 * config and environment integration requires `'plain'` for the environment,
 * and neither default would be right in the other place.
 */

/**
 * A declared key set defaults to `'credential'`.
 *
 * The caller named a secret and declared its fields. A payload that grows a
 * field is the common case, and the failure that matters is a new secret
 * arriving unwrapped.
 */
export const DECLARED_FALLBACK: FieldClass = 'credential';

/** The spec for a `getJson` call. */
export function jsonSpec<F extends FieldMap>(input: GetJsonOptions<F>): CompiledClassification {
  // Own fields only. An inherited `fallback: 'plain'` or a catch-all rule
  // would leave every field the caller did not declare unwrapped.
  const options = ownOptions(input);
  const spec: ClassificationSpec = {
    fields: options.fields,
    ...(options.rules === undefined ? {} : { rules: options.rules }),
    fallback: options.fallback ?? DECLARED_FALLBACK,
  };

  // Compiled from a null-prototype copy, because core reads `rules` and
  // `fields` off the spec it is handed, and a literal that leaves `rules` out
  // would hand it a catch-all rule from `Object.prototype`.
  return compileClassification(ownOptions(spec));
}

/**
 * The spec for a `getAll` call.
 *
 * There is no default here and the option is typed as required, so this
 * function has nothing to decide. The reason is in `GetAllOptions.fallback`:
 * fail-closed breaks a mixed config store in a way that looks like a
 * configuration bug, and fail-open under-protects a store where everything is
 * secret by construction. Requiring the option is the one place in this design
 * where no default is better than either default.
 */
export function allSpec(input: GetAllOptions): CompiledClassification {
  // Own fields only, so a fallback the caller left out is refused below
  // rather than read from `Object.prototype`, and an inherited `fields` map
  // cannot declare a key plain.
  const options = ownOptions(input);

  if (options.fallback === undefined) {
    throw new Error(
      'getAll requires an explicit fallback. Use `plain` for a store that mixes ' +
        'configuration with secrets, and `credential` for one where everything is secret.'
    );
  }

  const spec: ClassificationSpec = {
    ...(options.fields === undefined ? {} : { fields: options.fields }),
    ...(options.rules === undefined ? {} : { rules: options.rules }),
    fallback: options.fallback,
  };

  // A null-prototype copy, for the reason `jsonSpec` gives: a spec with no
  // `fields` would otherwise compile an inherited map that declares keys plain.
  return compileClassification(ownOptions(spec));
}
