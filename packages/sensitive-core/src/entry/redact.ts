/**
 * `@platform-sec/sensitive-string-core/redact`: the structure walks that
 * redact every sensitive value they meet, for logging and serialization, and
 * the marker a redaction substitutes for an object it could not read at all.
 */

export {
  UNREADABLE,
  redactInStructure,
  redactCopy,
  safeLog,
  safeStringify,
  createSensitiveSerializer,
  containsSensitive,
  sensitiveClassesIn,
} from '@platform-sec/sensitive-string-lite/redact';
export type { SafeStringifyOptions } from '@platform-sec/sensitive-string-lite/redact';
