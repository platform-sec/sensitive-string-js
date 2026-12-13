/**
 * `@platform-sec/sensitive-string-lite/testing`: The resets of the process-wide state, for a test
 * that has to start from the defaults.
 *
 * Kept off every other entry point because each one undoes a decision the
 * application made for the whole process: `resetPolicies()` drops every
 * registered policy, `resetSealing()` zeroes every sealing key, so every
 * sealed value in the process becomes unreadable, `resetEnvironmentInfo()`
 * undoes the declared environment and its lock, and `resetMemoryHygiene()`
 * forgets the tracked values. Nothing here is gated: an import of this subpath
 * outside a test is what a review should look for.
 */

export { resetPolicies } from '../policy.js';
export { resetEnvironmentInfo } from '../environment.js';
export { resetMemoryHygiene } from '../hygiene.js';
export { resetSealing } from '../sealing.js';
export { resetRedactionMarkerCache } from '../redaction-marker.js';
