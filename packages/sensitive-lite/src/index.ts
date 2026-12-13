/**
 * @platform-sec/sensitive-string-lite
 *
 * The base class of sensitive values, with nothing ambient: no policy registry,
 * no reveal context taken from the surroundings, no process-global switch read.
 * A value redacts in `toString()`, `toJSON()` and `util.inspect()`, is read
 * through `reveal(ctx)` with the context passed, compares in constant time
 * where its policy says so, and carries the guards it was given.
 *
 * Everything else is a subpath, loaded only when imported: each guard and its
 * kind (`/ttl`, `/budget`, `/revocation`, `/environment`, `/destination`,
 * `/release`), the operations as functions of a value (`/strings`, `/regex`,
 * `/hash`, `/mask`), sealing, development mode, memory hygiene, the redaction
 * observers, the adapters, and the builders made for a class (`/worker`,
 * `/wrap`, `/template`).
 *
 * `@platform-sec/sensitive-string-core` is `SensitiveString`: this class bound
 * to the process registry, with every context optional and filled from the
 * ambient one.
 *
 * @example
 * ```ts
 * import { Sensitive } from '@platform-sec/sensitive-string-lite';
 * import { ttlGuard } from '@platform-sec/sensitive-string-lite/ttl';
 *
 * const token = new Sensitive(raw, 'credential', 'reset_token', {
 *   guards: [ttlGuard({ ttl: 15 * 60_000 })],
 * });
 * token.reveal({ name: 'send-reset-email' });
 * ```
 *
 * @packageDocumentation
 */

export type {
  SensitivityClass,
  SensitivityPolicy,
  SensitivityAdvisory,
  SensitiveOptions,
  ClassOptions,
  FacadeOnlyOption,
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

// The class, and the two ways to bind one to policies, kinds, observers and
// storage of its own
export { Sensitive, guardsOf, isSensitiveValue, policyOf, renewGuard } from './sensitive-string.js';
export type { BoundClass } from './sensitive-string.js';
export { bindSensitive, createSensitive } from './factory.js';
export type {
  BindSensitiveOptions,
  CreateSensitiveOptions,
  CreateSensitiveWithOptions,
  SensitiveWithOptions,
} from './factory.js';
export type { LivePolicies, OptionReader } from './class-policies.js';
export type { ValueObserver } from './observer.js';
export type { ValueStorage } from './storage.js';
export { defaultCombineClasses } from './default-policies.js';
// Options read as their caller set them, never from a polluted Object.prototype
export { ownOptions, refuseUnreadKeys } from './own-property.js';

// Guards: a check of the gate's, created per value from a spec
export { defineGuard, GUARD_SLOTS } from './guard.js';
export type {
  Guard,
  GuardAccess,
  GuardEntry,
  GuardHooks,
  GuardSlot,
  GuardSpec,
  RenewalPlan,
} from './guard.js';
export { UnserializableGuardError, UnknownWireFieldError } from './guard-kind.js';
export type { GuardKind, GuardWireTarget, WireFields, BoundPolicy } from './guard-kind.js';

// The refusals the class raises itself
export {
  SensitiveStringError,
  GuardRefusal,
  ClearedSensitiveValueError,
  RenewalNotAllowedError,
  SensitiveBsonError,
} from './errors.js';
export type { RenewalRefusal } from './errors.js';
export { RevealDuringRedactionError } from './redaction-scope.js';
// A second copy of this package refused at load, and a value of another copy
// refused at use.
export { DuplicateCopyError, ForeignCopyError, type CopyBrand } from './copy-brand.js';
