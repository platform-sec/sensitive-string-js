/**
 * The shape of every refusal this package raises.
 *
 * `SensitiveStringError` exists so a caller can catch "any refusal from this
 * library" without naming each one, and `code` exists so a log line or a
 * metric can discriminate them without a prototype chain. Both promises are
 * only worth anything if they hold for every error, including the next one
 * somebody adds.
 *
 * So this suite drives off the package's own export lists rather than a list
 * written here: an error added without the base, without a code, or with a
 * code that collides with an existing one fails, and so does one added
 * without a row in the sample table below.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as root from '../index.js';
import { SensitiveStringError } from '../index.js';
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

/** Every subpath of the package, by the key its `exports` map gives it. */
const SUBPATHS: Readonly<Record<string, Record<string, unknown>>> = {
  './classification': classification,
  './deterministic': deterministic,
  './patterns': patterns,
  './redact': redact,
  './redaction-marker': redactionMarker,
  './reference': reference,
  './template': template,
  './testing': testing,
  './winston': winston,
  './worker': worker,
  './wrap': wrap,
};

/**
 * The root and every subpath of the package, as one export list: an error
 * that ships from a subpath is part of the taxonomy too.
 */
const core = Object.assign({}, root, ...Object.values(SUBPATHS)) as typeof root &
  typeof classification &
  typeof deterministic &
  typeof worker;

const CANARY = 'LEAKED_SECRET_abc123xyz';

/** Every export whose name ends in `Error`, which is the taxonomy plus its base. */
const EXPORTED_ERROR_NAMES = Object.keys(core)
  .filter((name) => name.endsWith('Error'))
  .sort();

/**
 * One constructed instance per concrete error, with its documented code.
 *
 * A table rather than reflection, because the constructors take different
 * arguments and a generic `new C()` would assert on errors built out of
 * nothing. The completeness check below is what keeps it honest.
 */
/** The refusals of the gate's slots, which sit under `GuardRefusal`. */
const GUARD_REFUSALS: ReadonlySet<string> = new Set([
  'RevokedSensitiveValueError',
  'ExpiredSensitiveValueError',
  'EnvironmentRestrictedError',
  'DestinationRestrictedError',
  'UnreleasedSensitiveValueError',
  'RevealLimitExceededError',
  'RevealRateLimitError',
]);

const SAMPLES: readonly (readonly [string, SensitiveStringError, string])[] = [
  [
    'ExpiredSensitiveValueError',
    new core.ExpiredSensitiveValueError(new Date(0), new Date(1), 'otp', 'key'),
    'expired-value',
  ],
  [
    'RenewalNotAllowedError',
    new core.RenewalNotAllowedError('policy', 'session'),
    'renewal-not-allowed',
  ],
  [
    'RevealDuringRedactionError',
    new core.RevealDuringRedactionError('credential', 'api_key'),
    'reveal-during-redaction',
  ],
  [
    'RevealLimitExceededError',
    new core.RevealLimitExceededError(1, 2, 'bootstrap'),
    'reveal-limit-exceeded',
  ],
  ['RevealRateLimitError', new core.RevealRateLimitError(50, 10, 'api_key'), 'reveal-rate-limited'],
  [
    'RevokedSensitiveValueError',
    new core.RevokedSensitiveValueError('rotated', new Date(0), 'api_key'),
    'revoked-value',
  ],
  [
    'MalformedWorkerPayloadError',
    new core.MalformedWorkerPayloadError('detail'),
    'malformed-payload',
  ],
  ['ConsumedWorkerPayloadError', new core.ConsumedWorkerPayloadError(), 'consumed-payload'],
  ['MissingWorkerValueError', new core.MissingWorkerValueError('token'), 'missing-value'],
  [
    'UnregisteredClassError',
    new core.UnregisteredClassError('ssn', 'pii', ['sensitive', 'credential']),
    'unregistered-class',
  ],
  ['UnauditedWorkerError', new core.UnauditedWorkerError(), 'unaudited-worker'],
  [
    'UnportableDataError',
    new core.UnportableDataError('data.f', 'clone', 'why'),
    'unportable-data',
  ],
  [
    'UnshareableConstraintError',
    new core.UnshareableConstraintError('boot', ['maxReveals']),
    'unshareable-constraint',
  ],
  [
    'UnserializableGuardError',
    new core.UnserializableGuardError(['geo-fence'], 'api_key'),
    'unserializable-guard',
  ],
  [
    'UnknownWireFieldError',
    new core.UnknownWireFieldError(['geoFence'], 'api_key'),
    'unknown-wire-field',
  ],
  [
    'EnvironmentRestrictedError',
    new core.EnvironmentRestrictedError('region', 'us-east-1', ['eu-*'], undefined, 'eu_pii'),
    'environment-restricted',
  ],
  ['EnvironmentLockedError', new core.EnvironmentLockedError(), 'environment-locked'],
  [
    'UnreleasedSensitiveValueError',
    new core.UnreleasedSensitiveValueError('pending', 'ssh_password'),
    'unreleased-value',
  ],
  [
    'DestinationRestrictedError',
    new core.DestinationRestrictedError('host', 'evil.example.net', ['api.example.com'], 'token'),
    'destination-restricted',
  ],
  [
    'UnserializableRestrictionError',
    new core.UnserializableRestrictionError('eu_pii'),
    'unserializable-restriction',
  ],
  [
    'DeterministicRedactionNotAllowedError',
    new core.DeterministicRedactionNotAllowedError('credential'),
    'deterministic-redaction-refused',
  ],
  [
    'ClearedSensitiveValueError',
    new core.ClearedSensitiveValueError(new Date(0), new Date(1), 'db_password'),
    'cleared-value',
  ],
  [
    'SensitiveBsonError',
    new core.SensitiveBsonError('credential', 'token'),
    'bson-serialization-refused',
  ],
  [
    'SealingUnavailableError',
    new core.SealingUnavailableError('generations-exhausted', 'db_password'),
    'sealing-unavailable',
  ],
  [
    'SealingKeyDestroyedError',
    new core.SealingKeyDestroyedError(new Date(0), new Date(1), 'db_password'),
    'sealing-key-destroyed',
  ],
  [
    'SealedValueIntegrityError',
    new core.SealedValueIntegrityError('db_password'),
    'sealed-value-integrity',
  ],
  [
    'DuplicateCopyError',
    new core.DuplicateCopyError(
      { path: '/a/sensitive-string.js', version: '0.6.1' },
      { path: '/b/sensitive-string.js', version: '0.7.0' }
    ),
    'duplicate-copy',
  ],
  [
    'ForeignCopyError',
    new core.ForeignCopyError(
      'equals',
      { path: '/a/sensitive-string.js', version: '0.6.1', evaluation: 1 },
      { path: '/b/sensitive-string.js', version: '0.7.0', evaluation: 1 }
    ),
    'foreign-copy',
  ],
  ['NotSensitiveStringError', new core.NotSensitiveStringError('toDriver'), 'not-sensitive-string'],
];

describe('the error taxonomy', () => {
  it('reads every subpath the package exports', () => {
    // An error on a subpath this file does not import would go unsampled.
    const manifest = JSON.parse(readFileSync(join(__dirname, '../../package.json'), 'utf8')) as {
      exports: Record<string, unknown>;
    };

    expect(Object.keys(SUBPATHS).sort()).toEqual(
      Object.keys(manifest.exports)
        .filter((key) => key !== '.')
        .sort()
    );
  });

  it('samples every concrete error the package exports', () => {
    // The check that makes this file self-maintaining. A new error class
    // exported without a row here fails, rather than shipping with none of
    // the guarantees below asserted about it.
    expect(SAMPLES.map(([name]) => name).sort()).toEqual(
      EXPORTED_ERROR_NAMES.filter((name) => name !== 'SensitiveStringError')
    );
  });

  it.each(EXPORTED_ERROR_NAMES.filter((name) => name !== 'SensitiveStringError'))(
    '%s extends SensitiveStringError, directly or through GuardRefusal',
    (name) => {
      // Read off the export rather than off the sample, so a class that is
      // exported but somehow absent from the table is still checked.
      const constructor = (core as unknown as Record<string, unknown>)[name];

      expect(Object.getPrototypeOf(constructor)).toBe(
        GUARD_REFUSALS.has(name) ? core.GuardRefusal : SensitiveStringError
      );
    }
  );

  it('puts every refusal of the gate under GuardRefusal, with the slot that refused', () => {
    // An explicit list rather than a pattern, so a refusal moved out from under
    // the base fails here instead of quietly joining the other branch above.
    expect(Object.getPrototypeOf(core.GuardRefusal)).toBe(SensitiveStringError);

    const slots = Object.fromEntries(
      SAMPLES.filter(([name]) => GUARD_REFUSALS.has(name)).map(([name, error]) => {
        expect(error).toBeInstanceOf(core.GuardRefusal);
        return [name, (error as root.GuardRefusal).slot];
      })
    );

    expect(slots).toEqual({
      RevokedSensitiveValueError: 'revoked',
      ExpiredSensitiveValueError: 'expired',
      EnvironmentRestrictedError: 'environment',
      DestinationRestrictedError: 'destination',
      UnreleasedSensitiveValueError: 'release',
      RevealLimitExceededError: 'budget',
      RevealRateLimitError: 'budget',
    });
  });

  it.each(SAMPLES)('%s is an Error, its own type, and carries its code', (name, error, code) => {
    // `instanceof Error` and the class's own `instanceof` both held before
    // the base was introduced, and a handler in the wild depends on each.
    expect(error).toBeInstanceOf(Error);
    expect(error).toBeInstanceOf(SensitiveStringError);
    expect(error.name).toBe(name);
    expect(error.code).toBe(code);
    // The name reaches a stack trace, which is where somebody reads it first.
    expect(error.stack).toContain(name);
  });

  it('gives every error a distinct code', () => {
    const codes = SAMPLES.map(([, error]) => error.code);

    expect(new Set(codes).size).toBe(codes.length);
  });

  it('spells every code as a stable, loggable slug', () => {
    // The flat discriminator a metric or a log line keys on. Anything that
    // needed quoting or casing would be a worse key than the class name.
    for (const [, error] of SAMPLES) {
      expect(error.code).toMatch(/^[a-z][a-z0-9-]*$/);
    }
  });

  it('catches any refusal through the base, which is the point of having one', () => {
    const caught: string[] = [];

    for (const [, error] of SAMPLES) {
      try {
        throw error;
      } catch (thrown) {
        if (thrown instanceof SensitiveStringError) {
          caught.push(thrown.code);
        }
      }
    }

    expect(caught).toHaveLength(SAMPLES.length);
  });

  it('echoes only the key or label the caller supplied, never anything else', () => {
    // A label, a payload key and a revocation reason are developer text and
    // appear in messages by design; that is what makes an error actionable.
    // What must never appear is the protected value. This one is built with
    // the canary in the caller-controlled slot, so the message is exactly the
    // library's own prose plus what the caller put there.
    const keyed = new core.MissingWorkerValueError(CANARY);
    expect(keyed.message).toContain(CANARY);
    expect(keyed.message.replaceAll(CANARY, '')).not.toContain('LEAKED');

    // And the two that take no caller text at all carry none, so neither a
    // key nor a label can reach them by any route.
    for (const error of [new core.ConsumedWorkerPayloadError(), new core.UnauditedWorkerError()]) {
      expect(error.message).not.toContain(CANARY);
      expect(error.message).toMatch(/^[\x20-\x7e]+$/);
    }
  });
});
