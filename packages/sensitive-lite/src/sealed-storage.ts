/**
 * Sealed storage: the value as AES-256-GCM ciphertext in a `Buffer`, through
 * the primitives in `sealing.ts`.
 *
 * `SensitiveString` is bound with {@link sealedStorage}, and a class from
 * `createSensitive()` takes it as `storage`. Either way the process-global
 * switches decide at construction: `setSealing({ sealByDefault })` for a value
 * that names no `sealed` option, and `strict` for one whose `sealed: true` the
 * process cannot honour. The base class never imports this module, so a class
 * bound without it loads no cipher.
 */

import {
  additionalData,
  openBox,
  sealBytes,
  sealing,
  SealingUnavailableError,
  utf8CodeUnits,
} from './sealing.js';
import { sealedOf, Sensitive, isSensitiveValue } from './sensitive-string.js';
import {
  defineStorage,
  PLAIN,
  SEAL,
  SEAL_REQUIRED,
  type SealedBox,
  type SealMode,
  type ValueStorage,
} from './storage.js';
import type { SensitivityClass } from './types.js';

/**
 * One value's ciphertext: `generation || iv || ciphertext || tag`, one
 * `Buffer`, 32 bytes of overhead. Its bytes are external to the V8 heap, so a
 * heap snapshot does not record them, and it can be zeroed, which a string can
 * never be.
 *
 * Held in a private field of the value and opened only from inside its gate,
 * which is what `INV-SEAL-003` rests on.
 */
class Box implements SealedBox {
  readonly #bytes: Buffer;
  readonly length: number;

  constructor(bytes: Buffer, length: number) {
    this.#bytes = bytes;
    this.length = length;
  }

  open(klass: string, label: string | undefined): Buffer {
    return openBox(this.#bytes, additionalData(klass, label), label);
  }

  erase(): void {
    this.#bytes.fill(0);
  }
}

function seal(
  bytes: Buffer,
  codeUnits: number,
  klass: string,
  label: string | undefined
): SealedBox {
  return new Box(sealBytes(bytes, additionalData(klass, label), label), codeUnits);
}

/**
 * Holds every value it is asked to seal as ciphertext, and decides from the
 * process's sealing switches which values those are.
 *
 * For `createSensitive({ storage: sealedStorage })`. Without it a class stores
 * every value as a string, refuses `{ sealed: true }` and `fromBuffer()`, and
 * ignores `sealByDefault`.
 */
export const sealedStorage: ValueStorage = defineStorage('sealed', {
  mode(sealed): SealMode {
    if (!(sealed ?? sealing.config.sealByDefault)) {
      return PLAIN;
    }

    // `strict` is a preference about a caller's request, so it applies only to
    // a `sealed: true` the caller named. A process default that cannot be met
    // falls back, as it always has.
    return sealed === true && sealing.config.strict ? SEAL_REQUIRED : SEAL;
  },

  sealString(value, klass, label, required) {
    const bytes = Buffer.from(value, 'utf8');

    try {
      return seal(bytes, value.length, klass, label);
    } catch (error) {
      if (error instanceof SealingUnavailableError && !required) {
        // The value stays a string. Not silent: `isSealed` reports false, which
        // is the same answer it gives in a process that never configured
        // sealing, and `strict` defaults to true precisely so a caller who
        // asked by name is refused instead.
        return undefined;
      }

      throw error;
    } finally {
      bytes.fill(0);
    }
  },

  measure: utf8CodeUnits,
  sealBytes: seal,
});

/**
 * Whether this value is held as ciphertext rather than as a string.
 *
 * Decided once, at construction, from the `sealed` option or the process
 * default, and never afterwards. A derivative reports `true` when any value it
 * was built from does. Always `false` for a value of a class bound without
 * {@link sealedStorage}.
 *
 * `false` in a process that never configured sealing, and `false` on a value
 * whose `sealed: true` fell back because sealing was unavailable and `strict`
 * was off. There is no state in which this reports `true` for a value holding a
 * plaintext string.
 *
 * @throws TypeError If `value` is not a protected value.
 */
export function isSealed(value: Sensitive<SensitivityClass>): boolean {
  if (!isSensitiveValue(value, 'isSealed')) {
    throw new TypeError('isSealed expects a protected value');
  }

  return sealedOf(value);
}
