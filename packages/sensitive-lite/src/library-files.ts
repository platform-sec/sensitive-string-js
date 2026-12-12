/**
 * The files whose stack frames are the library's rather than the caller's.
 *
 * Development mode captures a stack on construction and on every reveal and
 * shows the caller's frames alone. Every frame between its capture and the
 * caller is in a file that registered itself here: the class, the observers,
 * the operations and the facade. Kept apart from `dev-mode.ts` so those
 * modules can register without loading development mode, which a class from
 * `createSensitive()` loads only when it is given `devModeObserver`.
 *
 * @internal
 */

/** Every file that called {@link registerLibraryFile}. */
export const LIBRARY_FILES = new Set<string>();

/**
 * Mark the calling module's file as library code, so its frames are dropped
 * from the front of a stack development mode captures, and the stack names
 * whoever called into it. Call it once, at module scope, in each module of a
 * library that sits between its caller and a reveal. It marks a file and does
 * nothing else: no value, check or audit record depends on it.
 */
export function registerLibraryFile(): void {
  // Line 1 is this function's own frame and line 2 is its caller's.
  const file = frameFile(new Error().stack?.split('\n')[2]);

  if (file !== undefined) {
    LIBRARY_FILES.add(file);
  }
}

/**
 * The source file a stack frame names, or undefined when the frame has none.
 *
 * @internal
 */
export function frameFile(frame: string | undefined): string | undefined {
  if (frame === undefined) {
    return undefined;
  }

  // `at name (/dir/file.js:12:3)`, `at /dir/file.js:12:3`, and the `file://`
  // form ESM produces. The two trailing numbers are the position, so whatever
  // precedes them is the file, drive letter and all. The `at` of the unnamed
  // form is not part of it: a module's top level renders that way.
  return /(?:\(|^\s*at\s+)((?:[A-Za-z]:)?[^()]+?):\d+:\d+\)?\s*$/.exec(frame)?.[1];
}
