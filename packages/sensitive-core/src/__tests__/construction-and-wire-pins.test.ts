/**
 * Construction, wire format, refusal fields and renderings, pinned before the
 * class is split into a lean base and a facade that a factory builds.
 *
 * Each block covers something the rest of the suite left loose. The split moves
 * all of it: who constructs a derived or rebuilt value, which fields the wire
 * carries and which it ignores, and what a refusal carries for a caller to
 * branch on. A pin here that has to change names the step of the plan that
 * changes it.
 */

import { inspect } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ClearedSensitiveValueError,
  DestinationRestrictedError,
  RenewalNotAllowedError,
  RevokedSensitiveValueError,
  SensitiveString,
  UnknownWireFieldError,
  UnreleasedSensitiveValueError,
  getPolicy,
  pruneRevocations,
  registerPolicy,
  revokeByLabel,
  revokeByPattern,
  setEnvironmentInfo,
  withDevMode,
} from '../index.js';
import { st } from '../entry/template.js';
import type {
  RevealContext,
  RevealDetails,
  SensitiveStringOptions,
  SensitivityClass,
} from '../index.js';
import { decodeGuards } from '../../../sensitive-lite/src/guard-kind.js';
import { resolveBinding } from '../../../sensitive-lite/src/sensitive-string.js';
import { resetEnvironmentInfo, resetPolicies } from '../testing.js';

const CANARY = 'CONSTRUCTION_PIN_CANARY_5c0a';
const START = new Date('2026-12-10T12:00:00.000Z');

/** A user's subclass that fixes its class and label and counts its constructions. */
class ApiKey extends SensitiveString<'credential'> {
  static constructed = 0;

  constructor(
    value: string,
    _klass?: SensitivityClass,
    _label?: string,
    options?: SensitiveStringOptions
  ) {
    super(value, 'credential', 'api_key', { ...options, sealed: false });
    ApiKey.constructed++;
  }
}

function caught(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected a refusal');
}

describe('values the package builds run only the base constructor', () => {
  beforeEach(() => {
    resetPolicies();
    ApiKey.constructed = 0;
  });

  it('derives a base instance from a subclass instance, without running the subclass', () => {
    const key = new ApiKey(CANARY);
    const derivatives = [
      key.substring(0, 6),
      key.concat('-suffix'),
      key.map((v) => v.toLowerCase()),
      key.reclassify('sensitive'),
      st`prefix-${key}`,
    ];

    expect(ApiKey.constructed).toBe(1);
    for (const derived of derivatives) {
      expect(Object.getPrototypeOf(derived)).toBe(SensitiveString.prototype);
      expect(derived).not.toBeInstanceOf(ApiKey);
    }
    expect(derivatives[3]?.klass).toBe('sensitive');
  });

  it('keeps a derivative of a subclass instance a derivative: not renewable, sharing the deadline', () => {
    vi.useFakeTimers();
    vi.setSystemTime(START);
    try {
      registerPolicy({ ...getPolicy('credential'), allowRenewal: true }, { overwrite: true });
      const key = new ApiKey(CANARY, undefined, undefined, { ttl: 60_000, allowRenewal: true });
      const derived = key.substring(0, 6);

      expect(derived.expiresAt?.getTime()).toBe(key.expiresAt?.getTime());
      expect(derived.isRenewable()).toBe(false);
      expect(caught(() => derived.renew(1_000))).toMatchObject({
        constructor: RenewalNotAllowedError,
        reason: 'derived',
      });
      key.renew(1_000);
      expect(derived.expiresAt?.getTime()).toBe(key.expiresAt?.getTime());
    } finally {
      vi.useRealTimers();
    }
  });

  it('builds the static constructors with the base class, whatever class they are called on', () => {
    const fromBuffer = ApiKey.fromBuffer(Buffer.from(CANARY), 'credential', 'bytes');
    const fromOptional = ApiKey.fromOptional(CANARY, 'sensitive', 'optional');
    const deserialized = ApiKey.deserialize({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'wire',
    });

    expect(ApiKey.constructed).toBe(0);
    for (const built of [fromBuffer, fromOptional, deserialized]) {
      expect(Object.getPrototypeOf(built)).toBe(SensitiveString.prototype);
    }
    // The subclass's `{ sealed: false }` never applies, because its constructor never runs.
    expect(fromBuffer.isSealed).toBe(true);
    expect([fromBuffer.klass, fromOptional?.klass, deserialized.klass]).toEqual([
      'credential',
      'sensitive',
      'sensitive',
    ]);
    expect(deserialized.label).toBe('wire');
  });
});

describe('a policy with requireExpiration and defaultTtl', () => {
  beforeEach(() => {
    resetPolicies();
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
    resetPolicies();
  });

  it('applies defaultTtl only when the caller set no deadline, even a longer one', () => {
    registerPolicy({ ...getPolicy('sensitive'), defaultTtl: 60_000 }, { overwrite: true });

    expect(new SensitiveString(CANARY, 'sensitive').expiresAt?.getTime()).toBe(
      START.getTime() + 60_000
    );
    expect(
      new SensitiveString(CANARY, 'sensitive', undefined, { ttl: 600_000 }).expiresAt?.getTime()
    ).toBe(START.getTime() + 600_000);
  });

  it('lets every derivation through under requireExpiration, sharing the deadline', () => {
    registerPolicy({ ...getPolicy('sensitive'), requireExpiration: true }, { overwrite: true });
    const value = new SensitiveString(CANARY, 'sensitive', 'required', { ttl: 60_000 });
    const derivatives = [
      value.substring(0, 6),
      value.concat('x'),
      value.map((v) => v),
      st`${value}`,
      value.substring(0, 6).concat(value.substring(6)),
    ];

    for (const derived of derivatives) {
      expect(derived.expiresAt?.getTime()).toBe(START.getTime() + 60_000);
    }
    expect(derivatives[4]?.reveal()).toBe(CANARY);
  });
});

describe('the wire format', () => {
  beforeEach(() => {
    resetPolicies();
    resetEnvironmentInfo();
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
    resetPolicies();
    resetEnvironmentInfo();
  });

  it('writes exactly these fields for a value with every constraint that crosses', () => {
    setEnvironmentInfo({ environment: 'production', region: 'eu' });
    const value = new SensitiveString(CANARY, 'sensitive', 'full', {
      ttl: 60_000,
      restrictions: { allowedRegions: ['eu'] },
      destinations: { sinks: ['vault'], hosts: ['api.example.com'] },
    });

    expect(
      value.serialize({ name: 'wire', tags: { sink: 'vault', host: 'api.example.com' } })
    ).toEqual({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'full',
      expiresAt: '2026-12-10T12:01:00.000Z',
      restrictions: [{ allowedRegions: ['eu'] }],
      destinations: [{ sinks: ['vault'], hosts: ['api.example.com'] }],
    });
  });

  it('writes no budget, renewal or release field, and no label when there is none', () => {
    const value = new SensitiveString(CANARY, 'sensitive', undefined, {
      maxReveals: 5,
      allowRenewal: true,
      maxRenewals: 2,
      releasedBy: Promise.resolve(true),
    });

    return Promise.resolve().then(() => {
      expect(value.serialize()).toEqual({ __sensitive: true, klass: 'sensitive', value: CANARY });
    });
  });

  it('writes the earliest deadline of a value derived from several', () => {
    const later = new SensitiveString('aa', 'sensitive', 'later', { ttl: 60_000 });
    const sooner = new SensitiveString('bb', 'sensitive', 'sooner', { ttl: 30_000 });

    expect(later.concat(sooner).serialize()).toEqual({
      __sensitive: true,
      klass: 'sensitive',
      value: 'aabb',
      label: 'later/sooner',
      expiresAt: '2026-12-10T12:00:30.000Z',
    });
  });

  // Ignored until the end of step 2a, which gave every field the class reads
  // to a guard kind. A field nobody reads is a constraint the sender meant and
  // the receiver would drop, so it is refused, before the value is built.
  it('refuses a field it does not know, naming it and never the value', () => {
    const error = caught(() =>
      SensitiveString.deserialize({
        __sensitive: true,
        klass: 'sensitive',
        value: CANARY,
        label: 'unknown-field',
        maxReveals: 1,
        futureGuard: { anything: true },
      })
    );

    expect(error).toMatchObject({
      constructor: UnknownWireFieldError,
      code: 'unknown-wire-field',
      fields: ['maxReveals', 'futureGuard'],
      label: 'unknown-field',
    });
    // Advice a SensitiveString user can follow: the class has every kind the
    // package makes, and a budget never crosses.
    expect((error as Error).message).toContain(
      "SensitiveString already has for each of the package's own"
    );
    expect((error as Error).message).toContain('such as a reveal budget or renewal rights');
    expect(String(error) + JSON.stringify(error)).not.toContain(CANARY);
  });

  it('still reads every field a kind of the class owns', () => {
    const value = SensitiveString.deserialize({
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'known-fields',
      expiresAt: '2026-12-10T12:01:00.000Z',
      restrictions: [{ allowedRegions: ['eu'] }],
      destinations: [{ sinks: ['vault'] }],
    });

    expect(value.expiresAt?.toISOString()).toBe('2026-12-10T12:01:00.000Z');
  });

  it('round-trips every field it writes', () => {
    setEnvironmentInfo({ environment: 'production', region: 'eu' });
    const ctx = { name: 'wire', tags: { sink: 'vault' } };
    const wire = new SensitiveString(CANARY, 'sensitive', 'round', {
      ttl: 60_000,
      restrictions: { allowedRegions: ['eu'] },
      destinations: { sinks: ['vault'] },
    }).serialize(ctx);

    expect(SensitiveString.deserialize(wire).serialize(ctx)).toEqual(wire);
  });

  // The core fields are read with `in`, so a payload whose fields reach it
  // through its prototype is accepted; its constraints must come with it, as
  // they did before step 2a, rather than leave a live, unconstrained value.
  describe('a payload whose fields are inherited', () => {
    const wire = {
      __sensitive: true,
      klass: 'sensitive',
      value: CANARY,
      label: 'inherited',
      expiresAt: '2026-12-10T11:00:00.000Z',
      restrictions: [{ allowedRegions: ['us'] }],
      destinations: [{ sinks: ['vault'] }],
    };
    const ctx: RevealContext = { name: 'wire', tags: { sink: 'vault' } };
    const refusal = (payload: object) => {
      const value = SensitiveString.deserialize(payload);
      return (caught(() => value.reveal(ctx)) as Error).name;
    };

    beforeEach(() => {
      setEnvironmentInfo({ environment: 'production', region: 'eu' });
    });

    it.each([
      ['revoked', { revoked: true }, 'RevokedSensitiveValueError'],
      ['expiresAt', {}, 'ExpiredSensitiveValueError'],
      ['restrictions', { expiresAt: undefined }, 'EnvironmentRestrictedError'],
    ])('keeps an inherited %s', (_field, override, expected) => {
      const own = { ...wire, ...override };
      if ('expiresAt' in override) delete (own as Partial<typeof own>).expiresAt;

      expect(refusal(own)).toBe(expected);
      expect(refusal(Object.create(own) as object)).toBe(expected);
    });

    it('keeps an inherited destination binding', () => {
      const { expiresAt: _e, restrictions: _r, ...rest } = wire;
      const value = SensitiveString.deserialize(Object.create(rest) as object);

      expect(caught(() => value.reveal({ name: 'wire', tags: { sink: 'log' } }))).toBeInstanceOf(
        DestinationRestrictedError
      );
      expect(value.reveal(ctx)).toBe(CANARY);
    });

    it('reads a constraint from a getter on the prototype of a carrier class', () => {
      class Carrier {
        readonly __sensitive = true;
        readonly klass = 'sensitive';
        readonly value = CANARY;
        get expiresAt(): string {
          return '2026-12-10T11:00:00.000Z';
        }
      }

      expect(refusal(new Carrier())).toBe('ExpiredSensitiveValueError');
    });

    // `decodeGuards()` lists a plain payload's guard fields from its for-in
    // walk instead of asking `in` for each kind field; these are the payloads
    // that walk would miss a field on, and one it must not.
    it('reads a non-enumerable constraint on a plain payload', () => {
      const own: Record<string, unknown> = { ...wire, restrictions: undefined };
      delete own['restrictions'];
      delete own['destinations'];
      delete own['expiresAt'];
      Object.defineProperty(own, 'expiresAt', { value: wire.expiresAt, enumerable: false });

      expect(refusal(own)).toBe('ExpiredSensitiveValueError');
    });

    it('reads a constraint on a payload with no prototype', () => {
      const { restrictions: _r, destinations: _d, ...rest } = wire;
      const bare = Object.assign(Object.create(null) as object, rest);

      expect(refusal(bare)).toBe('ExpiredSensitiveValueError');
    });

    it('reads an enumerable constraint every object inherits, as `in` does', () => {
      // Through the decoder alone: the constructor would read the polluted
      // field from its own options object too.
      const { expiresAt, restrictions: _r, destinations: _d, ...rest } = wire;
      const { kinds } = resolveBinding(SensitiveString).binding;
      const prototype = Object.prototype as Record<string, unknown>;
      let specs: readonly unknown[];

      prototype['expiresAt'] = expiresAt;

      try {
        specs = decodeGuards(kinds, { ...rest }, undefined, true);
      } finally {
        delete prototype['expiresAt'];
      }

      expect(specs).toHaveLength(1);
      expect(decodeGuards(kinds, { ...rest }, undefined, true)).toHaveLength(0);
    });

    it('refuses an inherited field it does not know', () => {
      const error = caught(() =>
        SensitiveString.deserialize(
          Object.create({ ...wire, expiresAt: undefined, futureGuard: 1 }) as object
        )
      );

      expect(error).toBeInstanceOf(UnknownWireFieldError);
      expect((error as UnknownWireFieldError).fields).toEqual(['futureGuard']);
    });
  });
});

describe('what each gate refusal carries', () => {
  beforeEach(() => {
    resetPolicies();
    pruneRevocations(Date.now() + 1);
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
    pruneRevocations(Date.now() + 1);
  });

  it.each([
    ['instance', (value: SensitiveString) => value.revoke('rotated'), 'rotated'],
    ['label', () => revokeByLabel('carried', 'leaked in a ticket'), 'leaked in a ticket'],
    ['pattern', () => revokeByPattern(/^carr/, 'vendor breach'), 'vendor breach'],
  ] as const)('RevokedSensitiveValueError, revoked by %s', (scope, revoke, reason) => {
    const value = new SensitiveString(CANARY, 'sensitive', 'carried');
    vi.setSystemTime(START.getTime() + 5_000);
    revoke(value);
    vi.setSystemTime(START.getTime() + 9_000);
    const error = caught(() => value.reveal());

    expect(error).toBeInstanceOf(RevokedSensitiveValueError);
    expect(error).toMatchObject({
      code: 'revoked-value',
      scope,
      reason,
      label: 'carried',
      revokedAt: new Date(START.getTime() + 5_000),
    });
    expect(String((error as Error).message)).not.toContain(CANARY);
  });

  it('ClearedSensitiveValueError', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'carried');
    vi.setSystemTime(START.getTime() + 1_000);
    value.clear();
    vi.setSystemTime(START.getTime() + 4_000);

    expect(caught(() => value.reveal())).toMatchObject({
      constructor: ClearedSensitiveValueError,
      code: 'cleared-value',
      clearedAt: new Date(START.getTime() + 1_000),
      attemptedAt: new Date(START.getTime() + 4_000),
      label: 'carried',
    });
  });

  it('DestinationRestrictedError', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'carried', {
      destinations: { sinks: ['vault'] },
    });

    expect(caught(() => value.reveal({ name: 'x', tags: { sink: 'log' } }))).toMatchObject({
      constructor: DestinationRestrictedError,
      code: 'destination-restricted',
      restriction: 'sink',
      currentValue: 'log',
      allowedValues: ['vault'],
      label: 'carried',
    });
  });

  it('UnreleasedSensitiveValueError, pending and refused', async () => {
    const pending = new SensitiveString(CANARY, 'sensitive', 'carried', {
      releasedBy: new Promise<boolean>(() => undefined),
    });
    const refused = new SensitiveString(CANARY, 'sensitive', 'carried', {
      releasedBy: Promise.resolve(false),
    });
    await Promise.resolve();
    await Promise.resolve();

    expect(caught(() => pending.reveal())).toMatchObject({
      constructor: UnreleasedSensitiveValueError,
      code: 'unreleased-value',
      status: 'pending',
      label: 'carried',
    });
    expect(caught(() => refused.reveal())).toMatchObject({
      constructor: UnreleasedSensitiveValueError,
      status: 'refused',
      label: 'carried',
    });
  });

  it.each([
    ['no-expiration', {}],
    ['policy', { ttl: 60_000, allowRenewal: false }],
    ['exhausted', { ttl: 60_000, allowRenewal: true, maxRenewals: 0 }],
  ] as const)('RenewalNotAllowedError for %s', (reason, options) => {
    const value = new SensitiveString(CANARY, 'sensitive', 'carried', options);

    expect(caught(() => value.renew(1_000))).toMatchObject({
      constructor: RenewalNotAllowedError,
      code: 'renewal-not-allowed',
      reason,
      label: 'carried',
    });
  });

  it('RenewalNotAllowedError for a renewal the lifetime cap absorbs', () => {
    registerPolicy({ ...getPolicy('sensitive'), maxTtl: 60_000 }, { overwrite: true });
    const value = new SensitiveString(CANARY, 'sensitive', 'carried', {
      ttl: 60_000,
      allowRenewal: true,
    });

    expect(caught(() => value.renew(1_000))).toMatchObject({ reason: 'capped' });
  });
});

describe('audit records and renderings', () => {
  beforeEach(() => {
    resetPolicies();
  });

  it('records the template tag as a reveal, once per interpolated value', () => {
    const seen: RevealDetails[] = [];
    const ctx: RevealContext = {
      name: 'template',
      auditReveal: (_v, details) => seen.push(details),
    };
    const a = new SensitiveString(CANARY, 'sensitive', 'a');
    const b = new SensitiveString(CANARY, 'credential', 'b');

    st({ ctx })`${a}:${b}`;

    expect(seen).toEqual([{ operation: 'reveal' }, { operation: 'reveal' }]);
  });

  it.each([
    ['sensitive', undefined, 'SensitiveString<sensitive> { [REDACTED:sensitive] }'],
    ['credential', undefined, 'SensitiveString<credential> { [REDACTED:credential] }'],
    ['credential', 'otp', 'SensitiveString<credential:otp> { [REDACTED:credential] }'],
  ] as const)('renders a %s value labelled %s exactly', (klass, label, inspected) => {
    const value = new SensitiveString(CANARY, klass, label);

    expect(inspect(value)).toBe(inspected);
    expect(String(value)).toBe(`[REDACTED:${klass}]`);
    // eslint-disable-next-line @typescript-eslint/restrict-template-expressions -- the implicit coercion is the subject of this test
    expect(`${value}`).toBe(`[REDACTED:${klass}]`);
    expect(JSON.stringify({ value })).toBe(`{"value":"[REDACTED:${klass}]"}`);
  });
});

describe('dev mode and a derivative', () => {
  beforeEach(() => {
    resetPolicies();
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('records the derivative at its creation, and the derivation as a read of the source', () => {
    // `__devInfo` answers only while dev mode is on, so it is read inside.
    const [sourceInfo, derivedInfo] = withDevMode({ enabled: true }, () => {
      const source = new SensitiveString(CANARY, 'sensitive', 'source');
      vi.setSystemTime(START.getTime() + 2_000);
      const derived = source.substring(0, 6);
      return [source.__devInfo, derived.__devInfo];
    });

    expect(derivedInfo).toMatchObject({
      createdAt: new Date(START.getTime() + 2_000),
      revealCount: 0,
    });
    expect(sourceInfo).toMatchObject({ createdAt: START, revealCount: 1 });
  });
});
