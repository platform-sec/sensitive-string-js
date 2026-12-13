/**
 * `@platform-sec/sensitive-string-drizzle/testing`: the resets of this
 * package's process-wide state, for tests. `resetClassifiedColumnNames()`
 * forgets every column this package built, which turns `sensitiveLogger`'s
 * parameter censor off for them, so it is not on the root, where a call in
 * application code would look like any other import.
 */

export { resetClassifiedColumnNames, resetPlainWriteReports } from './column.js';
