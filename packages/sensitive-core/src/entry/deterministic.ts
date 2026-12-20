/**
 * `@platform-sec/sensitive-string-core/deterministic`: deterministic
 * redaction. It changes what redacted output means, so it is opt-in through a
 * registered policy and never a default.
 */

export {
  createDeterministicRedactor,
  deterministicRedaction,
  DeterministicRedactionNotAllowedError,
} from '@platform-sec/sensitive-string-lite/deterministic';
export type { DeterministicRedactorOptions } from '@platform-sec/sensitive-string-lite/deterministic';
