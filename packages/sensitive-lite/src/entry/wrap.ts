/**
 * `@platform-sec/sensitive-string-lite/wrap`: Bulk wrapping by path and by classification, made
 * for a class, and the checks of a configuration.
 */

export {
  wrapFor,
  unwrapSensitiveByPath,
  validateSensitiveFieldConfig,
  checkSensitiveFieldsWrapped,
  checkClassifiedFieldsWrapped,
  type WrapFor,
  type OptionsOf,
  type SensitiveFieldConfig,
  type SensitiveFieldOptions,
  type WrappedResult,
  type ClassifiedWrapOptions,
} from '../wrap.js';
