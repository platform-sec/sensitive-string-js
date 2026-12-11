/**
 * `@platform-sec/sensitive-string-lite/derive`: Keyed derivation, shared by deterministic
 * redaction and by LLM entity handles.
 */

export {
  deriveKeyedToken,
  assertKeyedDerivationOptions,
  DEFAULT_DERIVED_TOKEN_LENGTH,
  MIN_DERIVED_TOKEN_LENGTH,
  MAX_DERIVED_TOKEN_LENGTH,
  MIN_DERIVATION_KEY_BYTES,
  type KeyedDerivationOptions,
} from '../derive.js';
