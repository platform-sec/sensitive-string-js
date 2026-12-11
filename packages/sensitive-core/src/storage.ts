/**
 * How a class stores a value: as the string it was given, which every class
 * does, or sealed into a box, which a class does only when it was given the
 * storage that seals.
 *
 * The base class holds either a string or a {@link SealedBox} and never imports
 * the cipher. `SensitiveString` is bound with `sealedStorage`
 * (`sealed-storage.ts`), and a class from `createSensitive()` only when given it
 * as `storage`. A class with none stores every value as a string: it refuses
 * `{ sealed: true }` and `fromBuffer()` rather than holding a plaintext string
 * for a caller who asked for a box.
 *
 * Only the package makes a storage: it is handed the plaintext of every value it
 * seals and returns it from every box it opens, so it is a capability, kept the
 * way an observer is (`observer.ts`), behind a module-private constructor.
 *
 * @internal
 */

/**
 * A sealed value's store: the ciphertext, and the one fact about the value that
 * is answered without opening it.
 */
export interface SealedBox {
  /** The value's length in UTF-16 code units, captured when it was sealed. */
  readonly length: number;
  /**
   * Decrypt into bytes the caller owns and may zero. `klass` and `label` are the
   * value's own, read at the call, so a rewrite of either since the seal makes
   * the box unreadable rather than the value reclassified.
   */
  open(klass: string, label: string | undefined): Buffer;
  /** Zero the ciphertext. */
  erase(): void;
}

/** How a new value is stored: as a string, sealed with a fallback, or sealed. */
export const PLAIN = 0;
export const SEAL = 1;
export const SEAL_REQUIRED = 2;
export type SealMode = typeof PLAIN | typeof SEAL | typeof SEAL_REQUIRED;

/** What a storage does. */
export interface StorageHooks {
  /**
   * How a value constructed with this `sealed` option is stored. Read at
   * construction, never afterwards. A derivative does not ask: it is sealed
   * when any of its sources is, whatever this answers.
   */
  readonly mode: (sealed: boolean | undefined) => SealMode;
  /**
   * Seal a string. `undefined` when the process cannot seal and `required` is
   * false, in which case the value stays a string.
   */
  readonly sealString: (
    value: string,
    klass: string,
    label: string | undefined,
    required: boolean
  ) => SealedBox | undefined;
  /**
   * The length in UTF-16 code units of UTF-8 bytes, refusing an invalid
   * sequence, without decoding them into a string.
   */
  readonly measure: (bytes: Buffer) => number;
  /** Seal bytes the caller owns and zeroes. Throws when the process cannot seal. */
  readonly sealBytes: (
    bytes: Buffer,
    codeUnits: number,
    klass: string,
    label: string | undefined
  ) => SealedBox;
}

const MINT = Symbol('ValueStorage');

let hooksOf: (storage: unknown) => StorageHooks | undefined;

/**
 * A way of storing a class's values, for `createSensitive({ storage })`.
 *
 * Opaque: the package makes each one, and holding one grants nothing beyond
 * passing it to a factory.
 */
export class ValueStorage {
  readonly #name: string;
  readonly #hooks: StorageHooks;

  /** @internal */
  constructor(mint: symbol, name: string, hooks: StorageHooks) {
    if (mint !== MINT) {
      throw new TypeError('A value storage is made by the package');
    }

    this.#name = name;
    this.#hooks = hooks;
  }

  /** What the storage is, as an error names it. */
  get name(): string {
    return this.#name;
  }

  static {
    hooksOf = (storage) =>
      typeof storage === 'object' && storage !== null && #hooks in storage
        ? storage.#hooks
        : undefined;
  }
}

/**
 * Make a storage. For the package's own modules.
 *
 * @internal
 */
export function defineStorage(name: string, hooks: StorageHooks): ValueStorage {
  return new ValueStorage(MINT, name, Object.freeze({ ...hooks }));
}

/**
 * The hooks a class is bound with, or `undefined` for a class that stores every
 * value as a string.
 *
 * @throws TypeError For anything but a storage the package made.
 */
export function compileStorage(
  storage: ValueStorage | undefined,
  caller: string
): StorageHooks | undefined {
  if (storage === undefined) {
    return undefined;
  }

  const hooks = hooksOf(storage);

  if (hooks === undefined) {
    throw new TypeError(`${caller}: storage must be one the package makes, such as sealedStorage`);
  }

  return hooks;
}
