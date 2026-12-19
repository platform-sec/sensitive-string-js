/**
 * `@platform-sec/sensitive-string-core/redaction-marker`: recognizing this
 * library's own redacted output, for the guards that refuse to hand a redaction
 * onward: a write that would persist one, a request body that would transmit
 * one, a column read that hands one back as if it were a value.
 */

export {
  containsRedactionMarker,
  redactionMatchers,
  MARKER_PREFIX,
} from '@platform-sec/sensitive-string-lite/redaction-marker';
