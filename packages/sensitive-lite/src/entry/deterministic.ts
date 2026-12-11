/**
 * `@platform-sec/sensitive-string-lite/deterministic`: Deterministic redaction: a rendering
 * derived from the value under a key, opt-in through a policy.
 */

export {
  createDeterministicRedactor,
  deterministicRedaction,
  DeterministicRedactionNotAllowedError,
  type DeterministicRedactorOptions,
} from '../deterministic.js';
