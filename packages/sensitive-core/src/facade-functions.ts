/**
 * The brand check for code that takes `SensitiveString` values and nothing
 * else of the library's, which core's root exports.
 *
 * The builders made for `SensitiveString` and the functions that fill a missing
 * context from the ambient store live in `facade-template.ts`, `facade-wrap.ts`
 * and `facade-worker.ts`, one per subpath, so the root loads none of them.
 */
import { SensitiveString } from './facade.js';
import { isSensitiveValue, SensitiveStringError } from '@platform-sec/sensitive-string-lite';
import type { SensitivityClass } from '@platform-sec/sensitive-string-lite';

// The brand check for code that takes SensitiveString values and nothing else
// of the library's. The integrations reveal a SensitiveString under the ambient
// context and treat anything else as plain data, so a value of a class from
// createSensitive() or bindSensitive() used to fail their instanceof test and go
// out, or be stored, as its marker or its two public fields with no error.

/**
 * A sensitive value of a class other than `SensitiveString`, handed to code
 * that reveals `SensitiveString` values only.
 */
export class NotSensitiveStringError extends SensitiveStringError {
  override readonly name = 'NotSensitiveStringError';
  override readonly code = 'not-sensitive-string';

  constructor(
    /** Where the value was handed in. */
    readonly operation: string
  ) {
    super(
      `${operation}: a sensitive value of a class other than SensitiveString, such as one ` +
        'from createSensitive() or bindSensitive(), was handed in. This takes SensitiveString ' +
        'values only, and would otherwise have used it as plain data, which stores or sends ' +
        'its redaction marker. Build it as a SensitiveString, or reveal it and pass the string ' +
        'where a string is accepted.'
    );
  }
}

/**
 * Whether `value` is a `SensitiveString`, with every other sensitive value
 * refused rather than answered `false`.
 *
 * Use it where a value that is not a `SensitiveString` is treated as plain
 * data. `false` means the value is not sensitive at all.
 *
 * @param operation - What to name in the refusal, such as the caller's function.
 * @throws NotSensitiveStringError If `value` is a value of another bound class.
 * @throws ForeignCopyError If `value` comes from another copy of the library,
 * or from another evaluation of this one.
 *
 * @example
 * ```ts
 * if (isSensitiveStringValue(value, 'toDriver')) {
 *   return value.reveal(ctx);
 * }
 * ```
 */
export function isSensitiveStringValue(
  value: unknown,
  operation: string
): value is SensitiveString<SensitivityClass> {
  if (value instanceof SensitiveString) {
    return true;
  }

  if (isSensitiveValue(value, operation)) {
    throw new NotSensitiveStringError(operation);
  }

  return false;
}
