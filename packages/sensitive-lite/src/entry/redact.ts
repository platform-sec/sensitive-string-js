/**
 * `@platform-sec/sensitive-string-lite/redact`: Redaction of structures: the walk, safe logging
 * and stringifying, and the detection of a value inside a structure.
 */

export {
  redactInStructure,
  safeLog,
  safeStringify,
  createSensitiveSerializer,
  containsSensitive,
  sensitiveClassesIn,
  type SafeStringifyOptions,
} from '../redact.js';
export { redactCopy } from '../redact-copy.js';
export { UNREADABLE } from '../probe.js';
