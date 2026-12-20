/**
 * The copy brand: how one loaded copy of this package tells a value of another
 * copy from a plain object.
 *
 * Every check this library makes on a value is a `#private` brand check, and
 * between two copies of the class no brand check passes. A value from another
 * copy used to be taken for a plain object: `concat()` and the template tags
 * appended its redaction marker as text, `equals()` refused it as the wrong
 * type, and the walkers copied its two public fields. Two checks make that
 * failure loud instead:
 *
 * - At load, the module that defines the class claims a `Symbol.for()` key on
 *   `globalThis` with its path and version. A copy of another version throws,
 *   naming both, because the process-global state every copy shares through
 *   `Symbol.for()` is shaped by the version that wrote it. A copy of the same
 *   version loads, wherever it is: the same file evaluated again, as
 *   `vi.resetModules()`, `jest.resetModules()` or a hot reload do, and the
 *   same install emitted into two files by a bundler, which Next.js does by
 *   default for a page and a route handler. The path is the file the stack
 *   names, which a bundle or a source map decides, so it identifies nothing a
 *   check could rest on, and two versions bundled into one file share one.
 * - At use, a value that fails the brand check is asked for the brand on its
 *   prototype. A value from another copy or another evaluation is refused with
 *   both named.
 *
 * The brand carries no authority. Anything in the process can write the key or
 * forge a prototype, and nothing here trusts either: it only detects an
 * accident, as the rest of the process-global state does.
 *
 * @internal
 */

import { SensitiveStringError } from './errors.js';
import { frameFile } from './library-files.js';

/**
 * This package's version, kept equal to its manifest's by
 * `scripts/source-versions.mjs`, which `pnpm release:check` runs.
 */
export const LITE_VERSION = '0.8.0';

/** The key, on `globalThis` and on the class's prototype. */
export const COPY_KEY = Symbol.for('@platform-sec/sensitive-string-lite/copy');

/** Which copy of the class a value or a load came from. */
export interface CopyBrand {
  /** The file that defines the class in that copy. */
  readonly path: string;
  /** The package version of that copy. */
  readonly version: string;
  /**
   * Which evaluation of this version's class this is in the process, counting
   * from 1 across every file that defines it, so two copies at one path can be
   * told apart.
   */
  readonly evaluation: number;
}

/** What the first copy to load leaves on `globalThis`. */
interface CopyRecord {
  readonly path: string;
  readonly version: string;
  evaluations: number;
}

/**
 * Raised at load when a copy of the package of another version loads into a
 * process that has one already.
 */
export class DuplicateCopyError extends SensitiveStringError {
  override readonly name = 'DuplicateCopyError';
  override readonly code = 'duplicate-copy';

  constructor(
    /** The copy that loaded first. */
    readonly loaded: Omit<CopyBrand, 'evaluation'>,
    /** The copy that was refused. */
    readonly loading: Omit<CopyBrand, 'evaluation'>
  ) {
    super(
      `@platform-sec/sensitive-string-lite is loaded in two versions: ${loading.version} at ` +
        `${loading.path}, while ${loaded.version} at ${loaded.path} is loaded already. ` +
        'Every copy shares its process-global state, and two versions may not agree on its ' +
        'shape. Install one version: align the ranges that depend on it, then dedupe the ' +
        'install.'
    );
  }
}

/**
 * Raised at use when a value from another copy of the package, or from another
 * evaluation of this one, reaches a function of this copy.
 */
export class ForeignCopyError extends SensitiveStringError {
  override readonly name = 'ForeignCopyError';
  override readonly code = 'foreign-copy';

  constructor(
    /** Where the value was handed in, such as `equals` or `concat`, when known. */
    readonly operation: string | undefined,
    /** The copy the value came from. */
    readonly theirs: CopyBrand,
    /** The copy that refused it. */
    readonly ours: CopyBrand
  ) {
    super(foreignMessage(operation, theirs, ours));
  }
}

function foreignMessage(operation: string | undefined, theirs: CopyBrand, ours: CopyBrand): string {
  const where = operation === undefined ? 'The value' : `${operation}: the value`;

  if (theirs.version !== ours.version) {
    return (
      `${where} was made by another copy of @platform-sec/sensitive-string-lite, ` +
      `${theirs.version} at ${theirs.path}, and this is ${ours.version} at ${ours.path}. ` +
      'Install one version.'
    );
  }

  const order = theirs.evaluation < ours.evaluation ? 'an earlier' : 'another';
  const remedy =
    'A value does not cross between copies. If a test reset the module registry or a hot ' +
    'reload ran, build the value again after it. If a bundler emitted the package into more ' +
    'than one file, keep @platform-sec/sensitive-string-core and ' +
    '@platform-sec/sensitive-string-lite out of the bundle (serverExternalPackages in ' +
    'Next.js, external in esbuild and webpack), so the process loads one copy.';

  return theirs.path === ours.path
    ? `${where} was made by ${order} evaluation of ${ours.path} ` +
        `(evaluation ${theirs.evaluation}; this is ${ours.evaluation}), as ` +
        'vi.resetModules(), jest.resetModules(), a hot reload or a bundle loaded twice ' +
        `make. ${remedy}`
    : `${where} was made by another copy of @platform-sec/sensitive-string-lite ` +
        `${ours.version}, at ${theirs.path} (evaluation ${theirs.evaluation}), and this is ` +
        `${ours.path} (evaluation ${ours.evaluation}). ${remedy}`;
}

/**
 * Claim the process for the copy whose class module calls this, at load.
 *
 * Returns this evaluation's brand, a fresh object every time, which is what
 * tells two evaluations of one file apart at use.
 *
 * @throws DuplicateCopyError If a copy of another version loaded first.
 */
export function claimCopy(): CopyBrand {
  // Line 1 is this function's own frame and line 2 is its caller's. A process
  // whose `Error.prepareStackTrace` returns something other than a string has
  // no frame to name.
  const stack: unknown = new Error().stack;
  const path =
    (typeof stack === 'string' ? frameFile(stack.split('\n')[2]) : undefined) ?? '<unknown>';
  const globals = globalThis as typeof globalThis & { [COPY_KEY]?: CopyRecord };
  const loaded = globals[COPY_KEY];

  if (loaded === undefined) {
    const record: CopyRecord = { path, version: LITE_VERSION, evaluations: 1 };
    Object.defineProperty(globals, COPY_KEY, { value: record, configurable: true });
    return Object.freeze({ path, version: LITE_VERSION, evaluation: 1 });
  }

  if (loaded.version !== LITE_VERSION) {
    throw new DuplicateCopyError(
      { path: loaded.path, version: loaded.version },
      { path, version: LITE_VERSION }
    );
  }

  loaded.evaluations += 1;
  return Object.freeze({ path, version: LITE_VERSION, evaluation: loaded.evaluations });
}

/**
 * The brand of a value from another copy or evaluation, or `undefined` for
 * anything else: a string, a plain object, or a value of this evaluation.
 *
 * Read only for a value that already failed this copy's brand check. Reading a
 * property can run a getter, which is the cost of asking; nothing the getter
 * returns is trusted beyond the message it ends up in.
 */
export function foreignCopyOf(value: unknown, ours: CopyBrand): CopyBrand | undefined {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) {
    return undefined;
  }

  let theirs: unknown;
  try {
    theirs = (value as { [COPY_KEY]?: unknown })[COPY_KEY];
  } catch {
    return undefined;
  }

  if (theirs === ours || typeof theirs !== 'object' || theirs === null) {
    return undefined;
  }

  const { path, version, evaluation } = theirs as Partial<CopyBrand>;
  return typeof path === 'string' && typeof version === 'string'
    ? { path, version, evaluation: typeof evaluation === 'number' ? evaluation : 0 }
    : undefined;
}
