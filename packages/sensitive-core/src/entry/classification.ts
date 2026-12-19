/**
 * `@platform-sec/sensitive-string-core/classification`: field classification,
 * shared by the integrations that decide which keys of a decoded payload get
 * wrapped.
 */

export {
  compileClassification,
  classifyField,
} from '@platform-sec/sensitive-string-lite/classification';
export type {
  FieldClass,
  ClassificationRule,
  ClassificationSpec,
  CompiledClassification,
} from '@platform-sec/sensitive-string-lite/classification';
