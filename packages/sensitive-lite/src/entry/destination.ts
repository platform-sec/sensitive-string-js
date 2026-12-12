/**
 * `@platform-sec/sensitive-string-lite/destination`: Destination binding: the guard and its kind,
 * checked against the reveal context's `sink`, `host` and `principal` tags.
 */

export {
  destinationGuard,
  destinationGuardKind,
  DestinationRestrictedError,
  type DestinationKind,
} from '../destination.js';
