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
} from './types.js';

export { SENSITIVITY_PRECEDENCE } from './types.js';

// Main class, bound to the policy registry
export { SensitiveString } from './facade.js';

// A class bound to a fixed set of policies instead, and the package's builders
// for a class other than `SensitiveString`
export type { Sensitive, PolicySource, BoundClass } from './sensitive-string.js';
export { bindSensitive, createSensitive } from './factory.js';
export type { BindSensitiveOptions, CreateSensitiveOptions } from './factory.js';
// What a class is given to read the registry live, and to read SensitiveString's
// options as guards, as SensitiveString is.
export { registryPolicies } from './policy.js';
export { sensitiveStringOptions } from './option-guards.js';
export type { LivePolicies, OptionReader } from './class-policies.js';
// What a class from createSensitive() is given as `observers` to be recorded by
// development mode, reported to the redaction observers and tracked or frozen
// by memory hygiene. SensitiveString has all three.
export { devModeObserver } from './dev-mode.js';
export { redactionObserver } from './redaction-observer.js';
export { memoryHygieneObserver } from './hygiene.js';
export type { ValueObserver } from './observer.js';
// What a class from createSensitive() is given as `storage` to hold a value as
// ciphertext and to build one with fromBuffer(), as SensitiveString can.
export { sealedStorage } from './sealed-storage.js';
export type { ValueStorage } from './storage.js';

// The base every refusal extends, so a caller can catch any of them at once
export { SensitiveStringError, GuardRefusal } from './errors.js';
export { defineGuard, GUARD_SLOTS } from './guard.js';
// The package's own guards and their kinds, for a class from createSensitive().
// SensitiveString builds them from today's options and needs neither.
export { releaseGuard, releaseKind } from './release.js';
export { destinationGuard, destinationKind } from './destination.js';
export { environmentGuard, environmentKind } from './environment.js';
export {
  budgetGuard,
  budgetKind,
  isExhausted,
  revealsRemaining,
  type RevealLimits,
} from './reveal-budget.js';
export { UnserializableGuardError, UnknownWireFieldError } from './guard-kind.js';
export type { GuardKind, GuardWireTarget, WireFields, BoundPolicy } from './guard-kind.js';
export type {
  Guard,
  GuardAccess,
  GuardEntry,
  GuardHooks,
  GuardSlot,
  GuardSpec,
  RenewalPlan,
} from './guard.js';
export { guardsOf, policyOf, renewGuard } from './sensitive-string.js';

// Expiration
export {
  ExpiredSensitiveValueError,
  RenewalNotAllowedError,
  ttlGuard,
  ttlKind,
  type DeadlineRenewal,
  type ExpiryOptions,
} from './ttl.js';
export { RevealDuringRedactionError } from './redaction-scope.js';

// BSON refusal.  on the class throws this; BSON honours toBSON() and
// ignores toJSON(), so without it a Mongo write silently persists the husk.
export { SensitiveBsonError } from './bson.js';
export type { RenewalRefusal } from './ttl.js';

// Reveal limits and rate limiting
export { RevealLimitExceededError, RevealRateLimitError } from './reveal-budget.js';

// Revocation
export {
  RevokedSensitiveValueError,
  RevocationList,
  revokeByLabel,
  revokeByPattern,
  pruneRevocations,
  revocationCount,
  revocationGuard,
  revocationKind,
} from './revocation.js';
export type { RevocationRecord } from './revocation.js';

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
} from './environment.js';
export type { RestrictionKind } from './environment.js';

// Destination binding: a value says which sinks and hosts it may be revealed
// toward, and the gate checks the reveal context's `sink` and `host` tags. The
// complement of the environment restrictions above: those ask where the
// process is, this asks where the plaintext is going.
export { DestinationRestrictedError } from './destination.js';
export type { DestinationKind } from './destination.js';

// A reveal that waits on a verification: the value is constructed with the
// check in flight and refuses every exposing read until the check says yes,
// for good if it says anything else.
export { UnreleasedSensitiveValueError } from './release.js';
export type { ReleaseStatus } from './release.js';

// Worker thread and child process handoff
export { toWorkerPayload, fromWorkerPayload, withWorkerPayload } from './facade-functions.js';
export type { AnySensitiveValues, WorkerPayload } from './facade-functions.js';
export {
  MalformedWorkerPayloadError,
  ConsumedWorkerPayloadError,
  MissingWorkerValueError,
  UnregisteredClassError,
  UnauditedWorkerError,
  UnportableDataError,
  UnshareableConstraintError,
  workerFor,
} from './worker.js';
export type {
  WorkerFor,
  WorkerTransport,
  SensitiveValues,
  PortableRevealContext,
  WorkerPayloadOptions,
  WorkerPayloadValues,
  FromWorkerPayloadOptions,
  ReceivedWorkerPayload,
} from './worker.js';

// The reference wire format. Minting and resolving live in
// `@platform-sec/sensitive-string-secrets`, which is the layer that knows the
// store, the version and the credentials; the format lives here because the
// walks that meet one on the way to a log line do.
export {
  REFERENCE_VERSION,
  carriesReferenceMarker,
  isSensitiveValueReference,
  referenceFormatVersion,
} from './reference.js';
export type { SensitiveValueReference } from './reference.js';

// Memory hygiene. `clear()` drops the library's reference to the plaintext and
// nothing else: JavaScript cannot zero a string, and whether the library held
// the last reference is a property of the calling code. The two switches are
// process-global under rule R6, both off by default, and both read at
// construction.
export {
  clearAllSensitiveValues,
  setMemoryHygiene,
  getMemoryHygiene,
  resetMemoryHygiene,
  trackedInstanceCount,
  ClearedSensitiveValueError,
} from './hygiene.js';
export type { MemoryHygieneConfig } from './hygiene.js';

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
} from './sealing.js';
export type { SealingConfig } from './sealing.js';

// Development mode
export { setDevMode, getDevModeConfig, withDevMode } from './dev-mode.js';
export type {
  DevModeConfig,
  DevInfo,
  RepeatedRevealOptions,
  RevealLogOptions,
} from './dev-mode.js';

// Redaction observers. A reveal is audited; a redaction was not recorded
// anywhere, and it is the number that says what the library prevented: every
// rendering of a marker is a place a plain string would have been written.
// The event carries the class, the label and the surface, never the value or
// its rendering, and an unobserved process pays one length read per rendering.
export { observeRedactions } from './redaction-observer.js';
export type { RedactionEvent, RedactionObserver, RedactionSurface } from './redaction-observer.js';

// Anchored patterns for common sensitive-value formats
export { patterns } from './patterns.js';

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
} from './derive.js';
export type { KeyedDerivationOptions } from './derive.js';

// Deterministic redaction, the first caller of that derivation inside core. It
// changes what redacted output means, so it is opt-in through a registered
// policy and never a default.
export {
  createDeterministicRedactor,
  deterministicRedaction,
  DeterministicRedactionNotAllowedError,
} from './deterministic.js';
export type { DeterministicRedactorOptions } from './deterministic.js';

// Template literals
export { sensitiveTemplate, st } from './facade-functions.js';
export type {
  SensitiveTemplateOptions,
  SensitiveTemplateTag,
  SensitiveTemplate,
} from './facade-functions.js';
export { templateFor } from './template.js';
export type { TemplateValue, TemplateFor, TemplateForOptions } from './template.js';

// Policy management
export {
  registerPolicy,
  getPolicy,
  getDefaultPolicy,
  hasPolicy,
  getRegisteredClasses,
  resetPolicies,
  defaultCombineClasses,
  policyRegistryVersion,
} from './policy.js';
export type { RegisterPolicyOptions } from './policy.js';

// Recognizing this library's own redacted output, for the guards that refuse to
// hand a redaction onward: a write that would persist one, a request body that
// would transmit one, a column read that hands one back as if it were a value.
export {
  containsRedactionMarker,
  redactionMatchers,
  resetRedactionMarkerCache,
  MARKER_PREFIX,
} from './redaction-marker.js';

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
export { UNREADABLE } from './probe.js';

// Redaction helpers
export {
  redactInStructure,
  safeLog,
  safeStringify,
  createSensitiveSerializer,
  containsSensitive,
  sensitiveClassesIn,
} from './redact.js';
export type { SafeStringifyOptions } from './redact.js';
export { redactCopy } from './redact-copy.js';

// Winston format
export { sensitiveFormat } from './winston.js';
export type { SensitiveFormatOptions, WinstonFormat, WinstonInfo } from './winston.js';

// Field classification, shared by the integrations that decide which keys of a
// decoded payload get wrapped
export { compileClassification, classifyField } from './classification.js';
export type {
  FieldClass,
  ClassificationRule,
  ClassificationSpec,
  CompiledClassification,
} from './classification.js';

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
  wrapFor,
} from './wrap.js';
export type {
  WrapFor,
  SensitiveFieldConfig,
  SensitiveFieldOptions,
  WrappedResult,
  ClassifiedWrapOptions,
} from './wrap.js';
