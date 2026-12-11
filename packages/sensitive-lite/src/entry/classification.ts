/**
 * `@platform-sec/sensitive-string-lite/classification`: Field classification by key name, for the
 * integrations that decide which keys of a payload to wrap.
 */

export {
  compileClassification,
  classifyField,
  type FieldClass,
  type ClassificationRule,
  type ClassificationSpec,
  type CompiledClassification,
} from '../classification.js';
