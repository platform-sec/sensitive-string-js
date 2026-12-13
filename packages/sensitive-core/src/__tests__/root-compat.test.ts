/**
 * Core's root is a compatibility promise: every name 0.6.1 exported, exported
 * still and of the same kind, so a consumer of 0.6.1 keeps working. The list is
 * the published 0.6.1 tarball's runtime exports, taken once. A type has no
 * runtime name, so the type surface is not covered here.
 *
 * The one deliberate break: the five resets of the process-wide state moved to
 * `@platform-sec/sensitive-string-core/testing`, so that a reset in
 * application code is an import a review can see. They are checked there.
 */
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as core from '../index.js';
import * as testing from '../testing.js';

/** The 0.6.1 root exports that moved to the `/testing` subpath. */
const MOVED_TO_TESTING: ReadonlySet<string> = new Set([
  'resetEnvironmentInfo',
  'resetMemoryHygiene',
  'resetPolicies',
  'resetRedactionMarkerCache',
  'resetSealing',
]);

const EXPORTED_IN_0_6_1 = [
  'ClearedSensitiveValueError',
  'ConsumedWorkerPayloadError',
  'DEFAULT_DERIVED_TOKEN_LENGTH',
  'DestinationRestrictedError',
  'DeterministicRedactionNotAllowedError',
  'EnvironmentLockedError',
  'EnvironmentRestrictedError',
  'ExpiredSensitiveValueError',
  'MARKER_PREFIX',
  'MAX_DERIVED_TOKEN_LENGTH',
  'MIN_DERIVATION_KEY_BYTES',
  'MIN_DERIVED_TOKEN_LENGTH',
  'MalformedWorkerPayloadError',
  'MissingWorkerValueError',
  'REFERENCE_VERSION',
  'RenewalNotAllowedError',
  'RevealDuringRedactionError',
  'RevealLimitExceededError',
  'RevealRateLimitError',
  'RevocationList',
  'RevokedSensitiveValueError',
  'SENSITIVITY_PRECEDENCE',
  'SealedValueIntegrityError',
  'SealingKeyDestroyedError',
  'SealingUnavailableError',
  'SensitiveBsonError',
  'SensitiveString',
  'SensitiveStringError',
  'UNREADABLE',
  'UnauditedWorkerError',
  'UnportableDataError',
  'UnregisteredClassError',
  'UnreleasedSensitiveValueError',
  'UnserializableRestrictionError',
  'UnshareableConstraintError',
  'assertKeyedDerivationOptions',
  'carriesReferenceMarker',
  'checkClassifiedFieldsWrapped',
  'checkSensitiveFieldsWrapped',
  'classifyField',
  'clearAllSensitiveValues',
  'compileClassification',
  'containsRedactionMarker',
  'containsSensitive',
  'createChildContext',
  'createDeterministicRedactor',
  'createSensitiveSerializer',
  'defaultCombineClasses',
  'deriveKeyedToken',
  'destroySealingKey',
  'deterministicRedaction',
  'fromWorkerPayload',
  'getCurrentRevealContext',
  'getDefaultPolicy',
  'getDevModeConfig',
  'getEnvironmentInfo',
  'getMemoryHygiene',
  'getPolicy',
  'getRegisteredClasses',
  'getSealing',
  'hasPolicy',
  'isEnvironmentLocked',
  'isSensitiveValueReference',
  'lockEnvironmentInfo',
  'observeRedactions',
  'patterns',
  'policyRegistryVersion',
  'pruneRevocations',
  'redactCopy',
  'redactInStructure',
  'redactionMatchers',
  'referenceFormatVersion',
  'registerPolicy',
  'resetEnvironmentInfo',
  'resetMemoryHygiene',
  'resetPolicies',
  'resetRedactionMarkerCache',
  'resetSealing',
  'revocationCount',
  'revokeByLabel',
  'revokeByPattern',
  'safeLog',
  'safeStringify',
  'sensitiveClassesIn',
  'sensitiveFormat',
  'sensitiveTemplate',
  'setDevMode',
  'setEnvironmentInfo',
  'setMemoryHygiene',
  'setSealing',
  'st',
  'toWorkerPayload',
  'trackedInstanceCount',
  'unwrapSensitiveByPath',
  'validateSensitiveFieldConfig',
  'withAuditedReveals',
  'withDevMode',
  'withRevealContext',
  'withWorkerPayload',
  'wrapSensitiveByClassification',
  'wrapSensitiveByPath',
] as const;

const KINDS_IN_0_6_1: Readonly<Record<string, string>> = {
  ClearedSensitiveValueError: 'function',
  ConsumedWorkerPayloadError: 'function',
  DEFAULT_DERIVED_TOKEN_LENGTH: 'number',
  DestinationRestrictedError: 'function',
  DeterministicRedactionNotAllowedError: 'function',
  EnvironmentLockedError: 'function',
  EnvironmentRestrictedError: 'function',
  ExpiredSensitiveValueError: 'function',
  MARKER_PREFIX: 'string',
  MAX_DERIVED_TOKEN_LENGTH: 'number',
  MIN_DERIVATION_KEY_BYTES: 'number',
  MIN_DERIVED_TOKEN_LENGTH: 'number',
  MalformedWorkerPayloadError: 'function',
  MissingWorkerValueError: 'function',
  REFERENCE_VERSION: 'number',
  RenewalNotAllowedError: 'function',
  RevealDuringRedactionError: 'function',
  RevealLimitExceededError: 'function',
  RevealRateLimitError: 'function',
  RevocationList: 'function',
  RevokedSensitiveValueError: 'function',
  SENSITIVITY_PRECEDENCE: 'object',
  SealedValueIntegrityError: 'function',
  SealingKeyDestroyedError: 'function',
  SealingUnavailableError: 'function',
  SensitiveBsonError: 'function',
  SensitiveString: 'function',
  SensitiveStringError: 'function',
  UNREADABLE: 'string',
  UnauditedWorkerError: 'function',
  UnportableDataError: 'function',
  UnregisteredClassError: 'function',
  UnreleasedSensitiveValueError: 'function',
  UnserializableRestrictionError: 'function',
  UnshareableConstraintError: 'function',
  assertKeyedDerivationOptions: 'function',
  carriesReferenceMarker: 'function',
  checkClassifiedFieldsWrapped: 'function',
  checkSensitiveFieldsWrapped: 'function',
  classifyField: 'function',
  clearAllSensitiveValues: 'function',
  compileClassification: 'function',
  containsRedactionMarker: 'function',
  containsSensitive: 'function',
  createChildContext: 'function',
  createDeterministicRedactor: 'function',
  createSensitiveSerializer: 'function',
  defaultCombineClasses: 'function',
  deriveKeyedToken: 'function',
  destroySealingKey: 'function',
  deterministicRedaction: 'function',
  fromWorkerPayload: 'function',
  getCurrentRevealContext: 'function',
  getDefaultPolicy: 'function',
  getDevModeConfig: 'function',
  getEnvironmentInfo: 'function',
  getMemoryHygiene: 'function',
  getPolicy: 'function',
  getRegisteredClasses: 'function',
  getSealing: 'function',
  hasPolicy: 'function',
  isEnvironmentLocked: 'function',
  isSensitiveValueReference: 'function',
  lockEnvironmentInfo: 'function',
  observeRedactions: 'function',
  patterns: 'object',
  policyRegistryVersion: 'function',
  pruneRevocations: 'function',
  redactCopy: 'function',
  redactInStructure: 'function',
  redactionMatchers: 'function',
  referenceFormatVersion: 'function',
  registerPolicy: 'function',
  resetEnvironmentInfo: 'function',
  resetMemoryHygiene: 'function',
  resetPolicies: 'function',
  resetRedactionMarkerCache: 'function',
  resetSealing: 'function',
  revocationCount: 'function',
  revokeByLabel: 'function',
  revokeByPattern: 'function',
  safeLog: 'function',
  safeStringify: 'function',
  sensitiveClassesIn: 'function',
  sensitiveFormat: 'function',
  sensitiveTemplate: 'function',
  setDevMode: 'function',
  setEnvironmentInfo: 'function',
  setMemoryHygiene: 'function',
  setSealing: 'function',
  st: 'function',
  toWorkerPayload: 'function',
  trackedInstanceCount: 'function',
  unwrapSensitiveByPath: 'function',
  validateSensitiveFieldConfig: 'function',
  withAuditedReveals: 'function',
  withDevMode: 'function',
  withRevealContext: 'function',
  withWorkerPayload: 'function',
  wrapSensitiveByClassification: 'function',
  wrapSensitiveByPath: 'function',
};

describe('the root exports of 0.6.1', () => {
  it('are all exported still, but for the resets', () => {
    const missing = EXPORTED_IN_0_6_1.filter(
      (name) => !MOVED_TO_TESTING.has(name) && !(name in core)
    );
    expect(missing).toEqual([]);
  });

  it('keep the kind each had', () => {
    const changed = EXPORTED_IN_0_6_1.filter(
      (name) =>
        !MOVED_TO_TESTING.has(name) &&
        typeof (core as Record<string, unknown>)[name] !== KINDS_IN_0_6_1[name]
    );
    expect(changed).toEqual([]);
  });

  it('have the resets on the /testing subpath and not on the root', () => {
    for (const name of MOVED_TO_TESTING) {
      expect(name in core, name).toBe(false);
      expect(typeof (testing as Record<string, unknown>)[name], name).toBe(KINDS_IN_0_6_1[name]);
    }
    expect(Object.keys(testing).sort()).toEqual([...MOVED_TO_TESTING].sort());
  });

  it("are on no other entry point: lite's root and subpaths, drizzle's and typeorm's roots", async () => {
    const packages = join(__dirname, '../../..');
    const liteEntries = join(packages, 'sensitive-lite/src/entry');
    const entries = [
      join(packages, 'sensitive-lite/src/index.ts'),
      ...readdirSync(liteEntries)
        .filter((file) => file.endsWith('.ts') && file !== 'testing.ts')
        .map((file) => join(liteEntries, file)),
      join(packages, 'sensitive-drizzle/src/index.ts'),
      join(packages, 'sensitive-typeorm/src/index.ts'),
    ];

    expect(entries.length).toBeGreaterThan(20);
    for (const entry of entries) {
      const exported = (await import(entry)) as Record<string, unknown>;

      for (const name of MOVED_TO_TESTING) {
        expect(name in exported, `${name} in ${entry}`).toBe(false);
      }
    }

    const liteTesting = (await import(join(liteEntries, 'testing.ts'))) as Record<string, unknown>;

    expect(Object.keys(liteTesting).sort()).toEqual([...MOVED_TO_TESTING].sort());
  });
});
