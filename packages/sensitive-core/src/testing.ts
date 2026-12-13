/**
 * `@platform-sec/sensitive-string-core/testing`: lite's resets of the
 * process-wide state, which core's root no longer exports. See
 * `@platform-sec/sensitive-string-lite/testing` for what each one undoes.
 */

export {
  resetEnvironmentInfo,
  resetMemoryHygiene,
  resetPolicies,
  resetRedactionMarkerCache,
  resetSealing,
} from '@platform-sec/sensitive-string-lite/testing';
