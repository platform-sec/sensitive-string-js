/**
 * @platform-sec/sensitive-string-core
 *
 * Enterprise-grade library for handling sensitive string data in Node.js.
 *
 * Features:
 * - Automatic redaction in logging, serialization, and display
 * - Type-safe sensitivity classification
 * - Explicit reveal with audit hooks
 * - Partial masking for support, debugging, and user confirmation
 * - Constant-time comparison for credentials
 * - AsyncLocalStorage context propagation
 * - An explicit handoff across worker threads and child processes
 *
 * @example
 * ```ts
 * import { SensitiveString, safeLog, withRevealContext } from '@platform-sec/sensitive-string-core';
 *
 * // Create a sensitive value
 * const apiKey = new SensitiveString(process.env.API_KEY!, 'credential', 'api_key');
 *
 * // Safe for logging
 * console.log('Authenticating with', apiKey);
 * // Output: Authenticating with SensitiveString<credential:api_key> { [REDACTED:credential] }
 *
 * // Explicit reveal with audit
 * await withRevealContext({ name: 'api-call', reason: 'authenticate' }, async () => {
 *   const raw = apiKey.reveal();
 *   await callApi(raw);
 * });
 * ```
 *
 * @packageDocumentation
 */

// Core types
export type {
  SensitivityClass,
  SensitivityPolicy,
  SensitivityAdvisory,
  SensitiveOptions,
  SensitiveStringOptions,
  SerializedSensitiveString,
  MaskOptions,
  MaskStrategy,
  MaskAuditDetails,
  HashAlgorithm,
  HashEncoding,
  HashOptions,
  HashAuditDetails,
  HmacOptions,
  HmacAuditDetails,
  RenewalOptions,
  RenewAuditDetails,
  ClearAuditDetails,
  AuditContext,
  RevealAccess,
  RevealAuditDetails,
  RevealContext,
  RevealDetails,
  RevocationRegistry,
  RevocationScope,
  EnvironmentInfo,
  EnvironmentRestrictions,
  SerializedEnvironmentRestrictions,
  DestinationBinding,
  SerializedDestinationBinding,
  RevokeAuditDetails,
  WorkerHandoffAuditDetails,
  ISensitiveString,
} from '@platform-sec/sensitive-string-lite';

export { SENSITIVITY_PRECEDENCE } from '@platform-sec/sensitive-string-lite';

// Main class, bound to the policy registry
export { SensitiveString } from './facade.js';
// The base class SensitiveString extends, and the types its members and errors
// name, so a caller can name them without importing lite. Every value of every
// class, SensitiveString's included, is an instance of Sensitive.
export {
  Sensitive,
  isSensitiveValue,
  type GuardSpec,
  type GuardWireTarget,
} from '@platform-sec/sensitive-string-lite';
// For code that takes SensitiveString values only: refuses a value of another
// class or another copy, where a bare instanceof would take it for plain data.
export { isSensitiveStringValue, NotSensitiveStringError } from './facade-functions.js';
// For code that reads an options object: a copy holding only what its caller
// set, so a field on a polluted Object.prototype is not read as the caller's.
export { ownOptions } from '@platform-sec/sensitive-string-lite';

// The base every refusal extends, so a caller can catch any of them at once
export { SensitiveStringError, GuardRefusal } from '@platform-sec/sensitive-string-lite';
// A guard of a SensitiveString that no kind sends, and a payload field no kind
// owns, are refused with these. Guards, kinds and classes of one's own come from
// @platform-sec/sensitive-string-lite.
export {
  UnserializableGuardError,
  UnknownWireFieldError,
} from '@platform-sec/sensitive-string-lite';

// Expiration
export { RenewalNotAllowedError } from '@platform-sec/sensitive-string-lite';
export { ExpiredSensitiveValueError } from '@platform-sec/sensitive-string-lite/ttl';
export { RevealDuringRedactionError } from '@platform-sec/sensitive-string-lite';
// A second copy of the lite package refused at load, and a value of another
// copy refused at use
export {
  DuplicateCopyError,
  ForeignCopyError,
  type CopyBrand,
} from '@platform-sec/sensitive-string-lite';

// BSON refusal. `toBSON()` on the class throws this; BSON honours toBSON() and
// ignores toJSON(), so without it a Mongo write silently persists the husk.
export { SensitiveBsonError } from '@platform-sec/sensitive-string-lite';
export type { RenewalRefusal } from '@platform-sec/sensitive-string-lite';

// Reveal limits and rate limiting
export {
  RevealLimitExceededError,
  RevealRateLimitError,
} from '@platform-sec/sensitive-string-lite/budget';

// Revocation
export {
  RevokedSensitiveValueError,
  RevocationList,
  revokeByLabel,
  revokeByPattern,
  pruneRevocations,
  revocationCount,
} from '@platform-sec/sensitive-string-lite/revocation';
export type { RevocationRecord } from '@platform-sec/sensitive-string-lite/revocation';

// Environment and region restrictions. The environment is process-global
// configuration under rule R6: it protects against a value being deployed
// somewhere it was not meant to run, not against a caller who wants it.
export {
  setEnvironmentInfo,
  getEnvironmentInfo,
  lockEnvironmentInfo,
  isEnvironmentLocked,
  resetEnvironmentInfo,
  EnvironmentRestrictedError,
  EnvironmentLockedError,
  UnserializableRestrictionError,
} from '@platform-sec/sensitive-string-lite/environment';
export type { RestrictionKind } from '@platform-sec/sensitive-string-lite/environment';

// Destination binding: a value says which sinks and hosts it may be revealed
// toward, and the gate checks the reveal context's `sink` and `host` tags. The
// complement of the environment restrictions above: those ask where the
// process is, this asks where the plaintext is going.
export { DestinationRestrictedError } from '@platform-sec/sensitive-string-lite/destination';
export type { DestinationKind } from '@platform-sec/sensitive-string-lite/destination';

// A reveal that waits on a verification: the value is constructed with the
// check in flight and refuses every exposing read until the check says yes,
// for good if it says anything else.
export { UnreleasedSensitiveValueError } from '@platform-sec/sensitive-string-lite/release';
export type { ReleaseStatus } from '@platform-sec/sensitive-string-lite/release';

// Worker thread and child process handoff
export { toWorkerPayload, fromWorkerPayload, withWorkerPayload } from './facade-functions.js';
export type {
  AnySensitiveValues,
  SensitiveStringValues as SensitiveValues,
  WorkerPayload,
} from './facade-functions.js';
export {
  MalformedWorkerPayloadError,
  ConsumedWorkerPayloadError,
  MissingWorkerValueError,
  UnregisteredClassError,
  UnauditedWorkerError,
  UnportableDataError,
  UnshareableConstraintError,
} from '@platform-sec/sensitive-string-lite/worker';
export type {
  WorkerTransport,
  PortableRevealContext,
  WorkerPayloadOptions,
  WorkerPayloadValues,
  FromWorkerPayloadOptions,
  ReceivedWorkerPayload,
} from '@platform-sec/sensitive-string-lite/worker';

// The reference wire format. Minting and resolving live in
// `@platform-sec/sensitive-string-secrets`, which is the layer that knows the
// store, the version and the credentials; the format lives here because the
// walks that meet one on the way to a log line do.
export {
  REFERENCE_VERSION,
  carriesReferenceMarker,
  isSensitiveValueReference,
  referenceFormatVersion,
} from '@platform-sec/sensitive-string-lite/reference';
export type { SensitiveValueReference } from '@platform-sec/sensitive-string-lite/reference';

// Memory hygiene. `clear()` drops the library's reference to the plaintext and
// nothing else: JavaScript cannot zero a string, and whether the library held
// the last reference is a property of the calling code. The two switches are
// process-global under rule R6, both off by default, and both read at
// construction.
export { ClearedSensitiveValueError } from '@platform-sec/sensitive-string-lite';
export {
  clearAllSensitiveValues,
  setMemoryHygiene,
  getMemoryHygiene,
  resetMemoryHygiene,
  trackedInstanceCount,
} from '@platform-sec/sensitive-string-lite/hygiene';
export type { MemoryHygieneConfig } from '@platform-sec/sensitive-string-lite/hygiene';

// Sealing: holding the value as AES-256-GCM ciphertext in a Buffer rather than
// as a string. Not encryption at rest, and encryption is not even what keeps a
// sealed value out of a heap snapshot, which a plain Buffer does on its own.
// What the key adds is that destroying it makes every sealed value in the
// process unreadable at once, and that a byte-oriented store lets `clear()` and
// `equals()` leave nothing behind. Off by default, per value or per process,
// and `sealed` is documented with the cost it carries.
export {
  setSealing,
  getSealing,
  resetSealing,
  destroySealingKey,
  SealingUnavailableError,
  SealingKeyDestroyedError,
  SealedValueIntegrityError,
} from '@platform-sec/sensitive-string-lite/sealing';
export type { SealingConfig } from '@platform-sec/sensitive-string-lite/sealing';

// Development mode
export {
  setDevMode,
  getDevModeConfig,
  withDevMode,
} from '@platform-sec/sensitive-string-lite/dev-mode';
export type {
  DevModeConfig,
  DevInfo,
  RepeatedRevealOptions,
  RevealLogOptions,
} from '@platform-sec/sensitive-string-lite/dev-mode';

// Redaction observers. A reveal is audited; a redaction was not recorded
// anywhere, and it is the number that says what the library prevented: every
// rendering of a marker is a place a plain string would have been written.
// The event carries the class, the label and the surface, never the value or
// its rendering, and an unobserved process pays one length read per rendering.
export { observeRedactions } from '@platform-sec/sensitive-string-lite/redaction-observer';
export type {
  RedactionEvent,
  RedactionObserver,
  RedactionSurface,
} from '@platform-sec/sensitive-string-lite/redaction-observer';

// Anchored patterns for common sensitive-value formats
export { patterns } from '@platform-sec/sensitive-string-lite/patterns';

// Keyed derivation, shared by deterministic redaction and by LLM entity
// handles. One implementation, because a truncated keyed HMAC over a
// low-entropy value has exactly one correct shape.
export {
  deriveKeyedToken,
  assertKeyedDerivationOptions,
  DEFAULT_DERIVED_TOKEN_LENGTH,
  MIN_DERIVED_TOKEN_LENGTH,
  MAX_DERIVED_TOKEN_LENGTH,
  MIN_DERIVATION_KEY_BYTES,
} from '@platform-sec/sensitive-string-lite/derive';
export type { KeyedDerivationOptions } from '@platform-sec/sensitive-string-lite/derive';

// Deterministic redaction, the first caller of that derivation inside core. It
// changes what redacted output means, so it is opt-in through a registered
// policy and never a default.
export {
  createDeterministicRedactor,
  deterministicRedaction,
  DeterministicRedactionNotAllowedError,
} from '@platform-sec/sensitive-string-lite/deterministic';
export type { DeterministicRedactorOptions } from '@platform-sec/sensitive-string-lite/deterministic';

// Template literals
export { sensitiveTemplate, st } from './facade-functions.js';
export type {
  SensitiveTemplateOptions,
  SensitiveTemplateTag,
  SensitiveTemplate,
} from './facade-functions.js';
export type { TemplateValue } from '@platform-sec/sensitive-string-lite/template';

// Policy management
export { defaultCombineClasses } from '@platform-sec/sensitive-string-lite';
export {
  registerPolicy,
  getPolicy,
  getDefaultPolicy,
  hasPolicy,
  getRegisteredClasses,
  resetPolicies,
  policyRegistryVersion,
} from '@platform-sec/sensitive-string-lite/registry';
export type { RegisterPolicyOptions } from '@platform-sec/sensitive-string-lite/registry';

// Recognizing this library's own redacted output, for the guards that refuse to
// hand a redaction onward: a write that would persist one, a request body that
// would transmit one, a column read that hands one back as if it were a value.
export {
  containsRedactionMarker,
  redactionMatchers,
  resetRedactionMarkerCache,
  MARKER_PREFIX,
} from '@platform-sec/sensitive-string-lite/redaction-marker';

// Context management
export {
  withRevealContext,
  getCurrentRevealContext,
  createChildContext,
  withAuditedReveals,
} from './context.js';

// The marker a redaction substitutes for an object it could not read at all.
// Exported because it appears in output, so a caller asserting on redacted
// values needs a name for it rather than a string literal.
export { UNREADABLE } from '@platform-sec/sensitive-string-lite/redact';

// Redaction helpers
export {
  redactInStructure,
  safeLog,
  safeStringify,
  createSensitiveSerializer,
  containsSensitive,
  sensitiveClassesIn,
} from '@platform-sec/sensitive-string-lite/redact';
export type { SafeStringifyOptions } from '@platform-sec/sensitive-string-lite/redact';
export { redactCopy } from '@platform-sec/sensitive-string-lite/redact';

// Winston format
export { sensitiveFormat } from '@platform-sec/sensitive-string-lite/winston';
export type {
  SensitiveFormatOptions,
  WinstonFormat,
  WinstonInfo,
} from '@platform-sec/sensitive-string-lite/winston';

// Field classification, shared by the integrations that decide which keys of a
// decoded payload get wrapped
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

// Bulk wrapping: by an enumerated path list when the payload's shape is known,
// and by classification when its keys are not the caller's to enumerate
export {
  wrapSensitiveByPath,
  unwrapSensitiveByPath,
  wrapSensitiveByClassification,
} from './facade-functions.js';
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
