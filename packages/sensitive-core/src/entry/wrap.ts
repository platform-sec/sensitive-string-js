/**
 * `@platform-sec/sensitive-string-core/wrap`: bulk wrapping into
 * `SensitiveString` values, by an enumerated path list when the payload's shape
 * is known and by classification when its keys are not the caller's to
 * enumerate, and the unwrap that fills a missing context from the ambient store.
 */

export {
  wrapSensitiveByPath,
  unwrapSensitiveByPath,
  wrapSensitiveByClassification,
} from '../facade-wrap.js';
export {
  validateSensitiveFieldConfig,
  checkSensitiveFieldsWrapped,
  checkClassifiedFieldsWrapped,
} from '@platform-sec/sensitive-string-lite/wrap';
export type {
  SensitiveFieldConfig,
  SensitiveFieldOptions,
  WrappedResult,
  ClassifiedWrapOptions,
} from '@platform-sec/sensitive-string-lite/wrap';
