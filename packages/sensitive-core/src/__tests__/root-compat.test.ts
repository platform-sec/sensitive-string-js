/**
 * Core's root is `SensitiveString`, what its members and errors name, and the
 * process-wide configuration it reads, and beyond itself, the brand check and
 * lite's re-exporting entries it loads nothing `SensitiveString` does not load
 * itself. The builders and walks that used to come with it are
 * subpaths of core, loaded only when imported.
 *
 * Every name 0.6.1 exported is still exported, of the same kind, from exactly
 * one entry point: the root, `@platform-sec/sensitive-string-core/testing` for
 * the five resets of the process-wide state (a reset in application code is an
 * import a review can see), or the subpath named below. The list is the
 * published 0.6.1 tarball's runtime exports, taken once. The names 0.7.0 added
 * stay on the root, and the two lists together are the root's whole runtime
 * surface. A type has no runtime name, so the type surface is not covered here.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runtimeImports } from './module-imports.js';
import * as core from '../index.js';
import * as testing from '../testing.js';
import * as classification from '../entry/classification.js';
import * as deterministic from '../entry/deterministic.js';
import * as patterns from '../entry/patterns.js';
import * as redact from '../entry/redact.js';
import * as redactionMarker from '../entry/redaction-marker.js';
import * as reference from '../entry/reference.js';
import * as template from '../entry/template.js';
import * as winston from '../entry/winston.js';
import * as worker from '../entry/worker.js';
import * as wrap from '../entry/wrap.js';

/** Each subpath of core but `/testing`, by the name its `exports` key gives it. */
const SUBPATHS: Readonly<Record<string, Record<string, unknown>>> = {
  classification,
  deterministic,
  patterns,
  redact,
  'redaction-marker': redactionMarker,
  reference,
  template,
  winston,
  worker,
  wrap,
};

/** The 0.6.1 root exports that moved to the `/testing` subpath. */
const MOVED_TO_TESTING: ReadonlySet<string> = new Set([
  'resetEnvironmentInfo',
  'resetMemoryHygiene',
  'resetPolicies',
  'resetRedactionMarkerCache',
  'resetSealing',
]);

/** The 0.6.1 root exports that moved to a subpath of core, and the subpath. */
const MOVED_TO_SUBPATH: Readonly<Record<string, string>> = {
  ConsumedWorkerPayloadError: 'worker',
  DeterministicRedactionNotAllowedError: 'deterministic',
  MARKER_PREFIX: 'redaction-marker',
  MalformedWorkerPayloadError: 'worker',
  MissingWorkerValueError: 'worker',
  REFERENCE_VERSION: 'reference',
  UNREADABLE: 'redact',
  UnauditedWorkerError: 'worker',
  UnportableDataError: 'worker',
  UnregisteredClassError: 'worker',
  UnshareableConstraintError: 'worker',
  carriesReferenceMarker: 'reference',
  checkClassifiedFieldsWrapped: 'wrap',
  checkSensitiveFieldsWrapped: 'wrap',
  classifyField: 'classification',
  compileClassification: 'classification',
  containsRedactionMarker: 'redaction-marker',
  containsSensitive: 'redact',
  createDeterministicRedactor: 'deterministic',
  createSensitiveSerializer: 'redact',
  deterministicRedaction: 'deterministic',
  fromWorkerPayload: 'worker',
  isSensitiveValueReference: 'reference',
  patterns: 'patterns',
  redactCopy: 'redact',
  redactInStructure: 'redact',
  redactionMatchers: 'redaction-marker',
  referenceFormatVersion: 'reference',
  safeLog: 'redact',
  safeStringify: 'redact',
  sensitiveClassesIn: 'redact',
  sensitiveFormat: 'winston',
  sensitiveTemplate: 'template',
  st: 'template',
  toWorkerPayload: 'worker',
  unwrapSensitiveByPath: 'wrap',
  validateSensitiveFieldConfig: 'wrap',
  withWorkerPayload: 'worker',
  wrapSensitiveByClassification: 'wrap',
  wrapSensitiveByPath: 'wrap',
};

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
  /** Every entry point of the package but the root, by its subpath. */
  const entries: Readonly<Record<string, Record<string, unknown>>> = { ...SUBPATHS, testing };

  /** Where `name` is exported, as `.` for the root and a subpath otherwise. */
  const homesOf = (name: string): string[] => [
    ...(name in core ? ['.'] : []),
    ...Object.keys(entries).filter((subpath) => name in entries[subpath]!),
  ];

  /** Where `name` belongs: the root, `testing`, or the subpath it moved to. */
  const homeOf = (name: string): string =>
    MOVED_TO_TESTING.has(name) ? 'testing' : (MOVED_TO_SUBPATH[name] ?? '.');

  it('are each exported from exactly one entry point: the root, /testing or a subpath', () => {
    const misplaced = EXPORTED_IN_0_6_1.map((name) => [name, homesOf(name)] as const).filter(
      ([name, homes]) => homes.length !== 1 || homes[0] !== homeOf(name)
    );
    expect(misplaced).toEqual([]);
  });

  it('keep the kind each had', () => {
    const changed = EXPORTED_IN_0_6_1.filter((name) => {
      const home = homeOf(name);
      const module = home === '.' ? (core as Record<string, unknown>) : entries[home];
      return typeof module?.[name] !== KINDS_IN_0_6_1[name];
    });
    expect(changed).toEqual([]);
  });

  it('name only subpaths the package exports', () => {
    const manifest = JSON.parse(readFileSync(join(__dirname, '../../package.json'), 'utf8')) as {
      exports: Record<string, unknown>;
    };
    const exported = Object.keys(manifest.exports)
      .filter((key) => key !== '.' && key !== './testing')
      .map((key) => key.slice(2))
      .sort();

    expect(exported).toEqual(Object.keys(SUBPATHS).sort());
    for (const subpath of Object.values(MOVED_TO_SUBPATH)) {
      expect(exported).toContain(subpath);
    }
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

/**
 * The runtime names 0.7.0's root added to 0.6.1's, taken once from the
 * published tarball. Each stays on the root.
 */
const ADDED_IN_0_7_0: Readonly<Record<string, string>> = {
  DuplicateCopyError: 'function',
  ForeignCopyError: 'function',
  GuardRefusal: 'function',
  NotSensitiveStringError: 'function',
  Sensitive: 'function',
  UnknownWireFieldError: 'function',
  UnserializableGuardError: 'function',
  isSensitiveStringValue: 'function',
  isSensitiveValue: 'function',
  ownOptions: 'function',
  refuseUnreadKeys: 'function',
};

describe('the root exports added in 0.7.0', () => {
  it('are each on the root, of the kind each had, and on no subpath', () => {
    const entries: Record<string, unknown>[] = [...Object.values(SUBPATHS), testing];
    const wrong = Object.entries(ADDED_IN_0_7_0).filter(
      ([name, kind]) =>
        typeof (core as Record<string, unknown>)[name] !== kind ||
        entries.some((entry) => name in entry)
    );

    expect(wrong).toEqual([]);
  });

  // With the 0.6.1 pins this fixes the root's whole runtime surface: a name
  // added to it is a module the root may now load, and is decided here.
  it('with the 0.6.1 names that stayed, are all the root exports', () => {
    const expected = [
      ...EXPORTED_IN_0_6_1.filter(
        (name) => !MOVED_TO_TESTING.has(name) && MOVED_TO_SUBPATH[name] === undefined
      ),
      ...Object.keys(ADDED_IN_0_7_0),
    ].sort();

    expect(Object.keys(core).sort()).toEqual(expected);
  });
});

describe('the root loads nothing SensitiveString does not', () => {
  const CORE_SRC = join(__dirname, '..');

  /** Each package a source may name, by name, and its directory. */
  const PACKAGES: ReadonlyArray<readonly [string, string]> = [
    ['@platform-sec/sensitive-string-lite', join(__dirname, '../../../sensitive-lite')],
    ['@platform-sec/sensitive-string-core', join(__dirname, '../..')],
  ];

  /**
   * The module a specifier names, as an absolute source path: a relative one
   * against the importing file, with or without its extension, and lite's or
   * core's own name through that package's `exports` map, mapped back from
   * `dist` to `src`, which is how the tests load lite too. Core's own name
   * counts: a module that imported a core subpath by name would load it.
   */
  function resolveSpecifier(from: string, specifier: string): string | undefined {
    if (specifier.startsWith('.')) {
      return join(dirname(from), specifier).replace(/(?:\.js)?$/, '.ts');
    }
    for (const [packageName, directory] of PACKAGES) {
      if (specifier === packageName || specifier.startsWith(`${packageName}/`)) {
        const key = `.${specifier.slice(packageName.length)}`;
        const target = (
          JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as {
            exports: Record<string, { default: string }>;
          }
        ).exports[key]?.default;
        return target === undefined
          ? undefined
          : join(directory, target.replace(/^\.\/dist\//, 'src/').replace(/\.js$/, '.ts'));
      }
    }
    return undefined;
  }

  function closure(root: string): Set<string> {
    const seen = new Set<string>();
    const pending = [root];

    for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
      if (!seen.has(file)) {
        seen.add(file);
        for (const specifier of runtimeImports(readFileSync(file, 'utf8'))) {
          const target = resolveSpecifier(file, specifier);
          if (target !== undefined) {
            pending.push(target);
          }
        }
      }
    }

    return seen;
  }

  /** A path to name in a failure: relative to the packages directory. */
  const name = (file: string): string => relative(join(__dirname, '../../..'), file);

  /** A subpath entry only re-exports: what it costs is the modules it names. */
  const isEntry = (file: string): boolean => file.includes('/src/entry/');

  const facade = closure(join(CORE_SRC, 'facade.ts'));

  it('reads the module graph it claims to', () => {
    expect([...facade].map(name)).toContain('sensitive-lite/src/sensitive-string.ts');
    expect([...facade].map(name)).toContain('sensitive-core/src/context.ts');
    expect([...closure(join(CORE_SRC, 'entry/redact.ts'))].map(name)).toContain(
      'sensitive-lite/src/redact.ts'
    );
    expect([...closure(join(CORE_SRC, 'entry/worker.ts'))].map(name)).toContain(
      'sensitive-lite/src/worker.ts'
    );
  });

  it("loads no module beyond the facade's but its own two", () => {
    const extra = [...closure(join(CORE_SRC, 'index.ts'))]
      .filter((file) => !facade.has(file) && !isEntry(file))
      .map(name)
      .sort();

    expect(extra).toEqual([
      'sensitive-core/src/facade-functions.ts',
      'sensitive-core/src/index.ts',
    ]);
  });

  // The closure above reads the source's imports, and follows neither a
  // builtin (`node:`), which Node loads with itself, nor a module reached
  // without a specifier. The built root is what a consumer loads: each entry
  // is required in a fresh process, which waits for a dynamic import to land
  // before it reads `require.cache`. It reads `dist`, which `pnpm verify` and
  // CI build before the tests, and is skipped where there is none.
  const DIST = join(__dirname, '../../dist');
  const loadedBy = (entry: string): string[] =>
    JSON.parse(
      execFileSync(
        process.execPath,
        [
          '-e',
          `require(${JSON.stringify(entry)}); setTimeout(() => process.stdout.write(JSON.stringify(Object.keys(require.cache))), 200);`,
        ],
        { encoding: 'utf8' }
      )
    ) as string[];

  it.skipIf(!existsSync(join(DIST, 'index.js')))(
    "built, loads three modules beyond the facade's, a dynamic import included",
    () => {
      const facadeLoads = new Set(loadedBy(join(DIST, 'facade.js')));
      const extra = loadedBy(join(DIST, 'index.js'))
        .filter((file) => !facadeLoads.has(file))
        .map(name)
        .sort();

      expect(facadeLoads.size).toBeGreaterThan(50);
      expect(extra).toEqual([
        'sensitive-core/dist/facade-functions.js',
        'sensitive-core/dist/index.js',
        'sensitive-lite/dist/entry/derive.js',
      ]);
    }
  );

  it.each(Object.keys(SUBPATHS))('/%s loads a module the root does not', (subpath) => {
    const root = closure(join(CORE_SRC, 'index.ts'));
    const own = [...closure(join(CORE_SRC, `entry/${subpath}.ts`))].filter(
      (file) => !root.has(file) && !isEntry(file)
    );

    expect(own.length).toBeGreaterThan(0);
  });
});
