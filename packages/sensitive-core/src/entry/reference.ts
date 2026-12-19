/**
 * `@platform-sec/sensitive-string-core/reference`: the reference wire format.
 * Minting and resolving live in `@platform-sec/sensitive-string-secrets`, which
 * is the layer that knows the store, the version and the credentials; the
 * format lives here because the walks that meet one on the way to a log line do.
 */

export {
  REFERENCE_VERSION,
  carriesReferenceMarker,
  isSensitiveValueReference,
  referenceFormatVersion,
} from '@platform-sec/sensitive-string-lite/reference';
export type { SensitiveValueReference } from '@platform-sec/sensitive-string-lite/reference';
