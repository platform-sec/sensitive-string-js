/**
 * `@platform-sec/sensitive-string-lite/redaction-marker`: Recognizing this library's own redacted
 * output, from the registry's policies.
 */

export {
  containsRedactionMarker,
  redactionMatchers,
  resetRedactionMarkerCache,
  MARKER_PREFIX,
} from '../redaction-marker.js';
