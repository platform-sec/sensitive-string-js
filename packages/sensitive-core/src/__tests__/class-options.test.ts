/**
 * Step 3a: the base class knows none of the package's guards. `SensitiveString`
 * reads today's options as guards through its binding; the base class and a
 * class from `createSensitive()` take guards as specs and refuse those options
 * rather than drop the constraint one asks for. The base class reads the
 * built-in policies, never the registry, and has no kinds. What an inspection
 * reports of a value's guards comes from the guards' own modules.
 */

import * as util from 'node:util';
import * as vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  type SensitivityClass,
  getPolicy,
  pruneRevocations,
  registerPolicy,
  RevocationList,
  revokeByLabel,
  RevokedSensitiveValueError,
  SensitiveString,
  setMemoryHygiene,
  trackedInstanceCount,
  UnknownWireFieldError,
  UnserializableGuardError,
  refuseUnreadKeys,
  wrapSensitiveByPath,
  type SensitiveFieldConfig,
} from '../index.js';
import {
  bindSensitive,
  createSensitive,
  guardsOf,
  type BoundClass,
  type CreateSensitiveOptions,
  type CreateSensitiveWithOptions,
  type SensitiveWithOptions,
} from '@platform-sec/sensitive-string-lite';
import type { SensitiveOptions as SensitiveOptionsFromRoot } from '../index.js';
import { budgetGuard, budgetGuardKind } from '@platform-sec/sensitive-string-lite/budget';
import { registryPolicies } from '@platform-sec/sensitive-string-lite/registry';
import { sensitiveStringOptions } from '@platform-sec/sensitive-string-lite/options';
import { destinationGuardKind } from '@platform-sec/sensitive-string-lite/destination';
import { environmentGuardKind } from '@platform-sec/sensitive-string-lite/environment';
import { releaseGuardKind } from '@platform-sec/sensitive-string-lite/release';
import {
  revocationGuard,
  revocationGuardKind,
  revoke,
} from '@platform-sec/sensitive-string-lite/revocation';
import { ttlGuard, ttlGuardKind } from '@platform-sec/sensitive-string-lite/ttl';
import { wrapFor } from '@platform-sec/sensitive-string-lite/wrap';
import { defineInspectMarker } from '../../../sensitive-lite/src/guard.js';
import { LivePolicies, OptionReader } from '../../../sensitive-lite/src/class-policies.js';
import { optionGuards } from '../../../sensitive-lite/src/option-guards.js';
import { substring } from '../../../sensitive-lite/src/strings.js';
import { Sensitive } from '../../../sensitive-lite/src/sensitive-string.js';
import type { ClassOptions, SensitiveStringOptions } from '../../../sensitive-lite/src/types.js';
import { resetMemoryHygiene, resetPolicies } from '../testing.js';

const CANARY = 'LEAKED_SECRET_class_options_7Qm2';

/**
 * Each option only `SensitiveString` reads, a value for it, its guard, and the
 * kind of guard the facade makes of it, given the options beside it that it
 * needs: a renewal setting or a callback means nothing without a deadline.
 */
const FACADE_OPTIONS: [keyof SensitiveStringOptions, unknown, string, string, object][] = [
  ['ttl', 1_000, 'ttlGuard()', 'ttl', {}],
  ['expiresAt', new Date(Date.now() + 60_000), 'ttlGuard()', 'ttl', {}],
  ['allowRenewal', true, 'ttlGuard()', 'ttl', { ttl: 1_000 }],
  ['maxRenewals', 2, 'ttlGuard()', 'ttl', { ttl: 1_000 }],
  ['onExpire', () => undefined, 'ttlGuard()', 'ttl', { ttl: 1_000 }],
  ['maxReveals', 1, 'budgetGuard()', 'budget', {}],
  ['revealWindow', 1_000, 'budgetGuard()', 'budget', { maxRevealsPerWindow: 1 }],
  ['maxRevealsPerWindow', 1, 'budgetGuard()', 'budget', { revealWindow: 1_000 }],
  ['revocationRegistry', new RevocationList(), 'revocationGuard()', 'revocation', {}],
  ['restrictions', { allowedEnvironments: ['test'] }, 'environmentGuard()', 'environment', {}],
  ['destinations', { sinks: ['api'] }, 'destinationGuard()', 'destination', {}],
  ['releasedBy', Promise.resolve(true), 'releaseGuard()', 'release', {}],
];

const ALL_KINDS = [
  environmentGuardKind,
  destinationGuardKind,
  ttlGuardKind,
  releaseGuardKind,
  budgetGuardKind,
  revocationGuardKind,
];

/** Every class that reads guards alone, including one given all six kinds. */
const GUARDS_ONLY: [string, () => typeof Sensitive][] = [
  ['the base class', () => Sensitive],
  ['a class from createSensitive()', () => createSensitive()],
  ['a class given every package kind', () => createSensitive({ kinds: ALL_KINDS })],
];

function caught(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }

  throw new Error('expected a throw');
}

afterEach(() => {
  vi.useRealTimers();
  pruneRevocations(Date.now() + 1);
  resetPolicies();
});

describe("SensitiveString's options", () => {
  describe.each(GUARDS_ONLY)('%s', (_name, make) => {
    it.each(FACADE_OPTIONS)('refuses %s, naming %s', (option, value, guard) => {
      const Cls = make();
      const error = caught(() => new Cls(CANARY, 'sensitive', 'o', { [option]: value }));

      expect(error).toBeInstanceOf(TypeError);
      expect((error as Error).message).toContain(`'${option}'`);
      expect((error as Error).message).toContain(`guards: [${guard}]`);
      expect((error as Error).message).not.toContain(CANARY);
    });

    it('takes an option set to undefined as absent, as the facade does', () => {
      const Cls = make();
      // As untyped code passes them, spread from a configuration with gaps.
      const options = {
        ttl: undefined,
        maxReveals: undefined,
      } as unknown as SensitiveStringOptions;
      const value = new Cls(CANARY, 'sensitive', 'o', options as ClassOptions);

      expect(value.reveal(undefined)).toBe(CANARY);
    });

    it('refuses an inherited option, which the facade would read', () => {
      const Cls = make();
      const options = Object.create({ maxReveals: 1 }) as SensitiveStringOptions;

      expect(() => new Cls(CANARY, 'sensitive', 'o', options as ClassOptions)).toThrow(
        /'maxReveals'/
      );
    });

    it('refuses an option held as a getter, a hidden property or behind a Proxy', () => {
      // Each would be read by the facade's reader, which reads by property, so
      // each is a constraint a class without it must refuse rather than drop.
      class Getter {
        get maxReveals(): number {
          return 0;
        }
      }
      const hidden = Object.defineProperty({}, 'maxReveals', { value: 0, enumerable: false });
      const proxied = new Proxy(
        {},
        { get: (_target, key) => (key === 'maxReveals' ? 0 : undefined), ownKeys: () => [] }
      );

      for (const options of [new Getter(), hidden, proxied]) {
        const Cls = make();

        expect(() => new Cls(CANARY, 'sensitive', 'o', options as unknown as ClassOptions)).toThrow(
          /'maxReveals'/
        );
      }
    });

    it('refuses the option before it reads the guards', () => {
      const Cls = make();
      const options = { ttl: 1_000, guards: 'not a list' } as unknown as SensitiveStringOptions;

      expect(() => new Cls(CANARY, 'sensitive', 'o', options as ClassOptions)).toThrow(/'ttl'/);
    });

    it('takes the same constraint as a guard', () => {
      const Cls = make();
      const value = new Cls(CANARY, 'sensitive', 'o', {
        guards: [budgetGuard({ maxReveals: 1 })],
      });

      expect(value.reveal(undefined)).toBe(CANARY);
      expect(() => value.reveal(undefined)).toThrow(/limit/i);
    });
  });

  it.each(FACADE_OPTIONS)('SensitiveString reads %s', (option, value, _guard, kind, beside) => {
    const made = new SensitiveString(CANARY, 'sensitive', 'o', { ...beside, [option]: value });
    const kinds = guardsOf(made).map(({ guard }) => guard.kind);

    expect(kinds).toContain(kind);
    // The registry's guard takes the place of the one every facade value gets.
    expect(kinds.filter((each) => each === 'revocation')).toHaveLength(1);
  });
});

describe('an option no class reads', () => {
  const EVERY_CLASS: [string, () => typeof Sensitive][] = [
    ['SensitiveString', () => SensitiveString],
    ...GUARDS_ONLY,
  ];

  describe.each(EVERY_CLASS)('%s', (_name, make) => {
    // A misspelled deadline and a singular destination: each read nowhere, so
    // each was a constraint the caller believed the value had.
    it.each([
      ['expiresIn', 1_000],
      ['destination', { hosts: ['api.example.com'] }],
      ['maxReveal', 1],
    ])('refuses %s, naming it and not the value', (option, value) => {
      const Cls = make();
      const error = caught(() => new Cls(CANARY, 'credential', 'o', { [option]: value }));

      expect(error).toBeInstanceOf(TypeError);
      expect((error as Error).message).toContain(`"${option}"`);
      expect((error as Error).message).toContain('sealed, guards');
      expect((error as Error).message).not.toContain(CANARY);
    });

    it('refuses one through fromOptional() too, with or without a value', () => {
      const Cls = make();
      const options = { expiresIn: 1 } as unknown as ClassOptions;

      for (const given of [CANARY, undefined, null, '']) {
        expect(() => Cls.fromOptional(given, 'credential', 'o', options)).toThrow(/"expiresIn"/);
      }
    });

    it('refuses an inherited and a non-enumerable one, which a reader would see', () => {
      const Cls = make();
      const inherited = Object.create({ expiresIn: 1_000 }) as object;
      const hidden = Object.defineProperty({}, 'expiresIn', { value: 1_000, enumerable: false });

      for (const each of [inherited, hidden]) {
        expect(() => new Cls(CANARY, 'sensitive', 'o', each)).toThrow(/"expiresIn"/);
      }
    });

    it('takes an unknown option set to undefined, a symbol and constructor as absent', () => {
      const Cls = make();
      class Options {}
      const options = [{ expiresIn: undefined }, { [Symbol('tag')]: true }, new Options()];

      for (const each of options) {
        const value = new Cls(CANARY, 'sensitive', 'o', each);

        expect(value.reveal(undefined)).toBe(CANARY);
      }
    });

    it('refuses options that are not an object, naming neither the value', () => {
      const Cls = make();

      for (const each of ['ttl', 5, true]) {
        const error = caught(
          () => new Cls(CANARY, 'sensitive', 'o', each as unknown as ClassOptions)
        );

        expect(error).toBeInstanceOf(TypeError);
        expect((error as Error).message).toMatch(/^Sensitive: options are an object/);
        expect((error as Error).message).not.toContain(CANARY);
      }
    });

    it('refuses before any option is read or an observer hears of the value', () => {
      const Cls = make();
      let reads = 0;
      const options = {
        get guards() {
          reads += 1;
          return [];
        },
        expiresIn: 1,
      };

      expect(() => new Cls(CANARY, 'sensitive', 'o', options)).toThrow(/"expiresIn"/);
      expect(reads).toBe(0);
    });

    it('quotes at most 64 characters of the name', () => {
      const Cls = make();
      const option = `x${'y'.repeat(200)}`;
      const error = caught(() => new Cls(CANARY, 'sensitive', 'o', { [option]: 1 }));

      expect((error as Error).message).toContain(`"${option.slice(0, 64)}..."`);
      expect((error as Error).message).not.toContain(option.slice(0, 65));
    });
  });

  it('leaves no value tracked by memory hygiene when it refuses', () => {
    setMemoryHygiene({ trackInstances: true });
    try {
      const before = trackedInstanceCount();

      expect(
        () =>
          new SensitiveString(CANARY, 'sensitive', 'o', { expiresIn: 1 } as unknown as ClassOptions)
      ).toThrow(TypeError);
      expect(trackedInstanceCount()).toBe(before);
    } finally {
      resetMemoryHygiene();
    }
  });

  it('names the unknown option ahead of a fault in a known one', () => {
    const both = () =>
      new SensitiveString(CANARY, 'sensitive', 'o', {
        ttl: -1,
        expiresIn: 1,
      } as unknown as ClassOptions);

    expect(both).toThrow(TypeError);
    expect(both).toThrow(/"expiresIn"/);
  });

  it('refuses one in fromBuffer() before the bytes are read, leaving them as given', () => {
    const bytes = Buffer.from(CANARY);
    const error = caught(() =>
      SensitiveString.fromBuffer(bytes, 'credential', 'o', {
        expiresIn: 1,
      } as unknown as ClassOptions)
    );

    expect(error).toBeInstanceOf(TypeError);
    expect((error as Error).message).toContain('"expiresIn"');
    expect((error as Error).message).not.toContain(CANARY);
    expect(bytes.toString()).toBe(CANARY);
  });

  it('keeps an inherited or non-enumerable known option through fromBuffer()', () => {
    const inherited = Object.create({ ttl: 60_000 }) as ClassOptions;
    const hidden = Object.defineProperty({}, 'ttl', {
      value: 60_000,
      enumerable: false,
    }) as ClassOptions;

    for (const each of [inherited, hidden]) {
      const value = SensitiveString.fromBuffer(Buffer.from(CANARY), 'sensitive', 'o', each);

      expect(guardsOf(value).map(({ guard }) => guard.kind)).toContain('ttl');
      value.clear();
    }
  });

  it('names the facade options for a class that reads them, and only for one', () => {
    const facade = caught(
      () =>
        new SensitiveString(CANARY, 'sensitive', 'o', { expiresIn: 1 } as unknown as ClassOptions)
    );

    expect((facade as Error).message).toContain('sealed, guards, ttl, expiresAt');

    const error = caught(
      () =>
        new (createSensitive())(CANARY, 'sensitive', 'o', {
          expiresIn: 1,
        } as unknown as ClassOptions)
    );

    expect((error as Error).message).not.toContain('ttl');
  });
});

describe("SensitiveString's order", () => {
  // Before the options became guards the constructor checked the expiry ahead
  // of the budget, and a value with both wrong reports the expiry's fault.
  it('checks the expiry options ahead of the budget', () => {
    const both = () => new SensitiveString(CANARY, 'sensitive', 'o', { ttl: -1, maxReveals: -1 });

    expect(both).toThrow(RangeError);
    expect(both).toThrow(/\bttl\b/);
    expect(both).not.toThrow(/maxReveals/);
  });
});

describe('revocationGuard()', () => {
  it('stands in for the revocation guard of a class with the kind', () => {
    const registry = new RevocationList();
    const Cls = createSensitive({ kinds: [revocationGuardKind] });
    const value = new Cls(CANARY, 'sensitive', 'listed', { guards: [revocationGuard(registry)] });
    const plain = new Cls(CANARY, 'sensitive', 'plain');

    expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['revocation']);
    expect(guardsOf(plain).map(({ guard }) => guard.kind)).toEqual(['revocation']);

    registry.revoke('listed', 'rotated');

    expect(caught(() => value.reveal(undefined))).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'registry',
    });
    expect(plain.reveal(undefined)).toBe(CANARY);
  });

  it('refuses something that is not a registry, naming itself', () => {
    expect(() => revocationGuard({} as never)).toThrow(
      'revocationGuard: the registry must have an isRevoked method'
    );
    expect(() => revocationGuard(null as never)).toThrow(
      'revocationGuard: the registry must be an object'
    );
  });
});

describe('the base class', () => {
  it('reads the built-in policies, not the registry', () => {
    registerPolicy(
      { ...getPolicy('sensitive'), redact: () => '[REGISTERED]' },
      { overwrite: true }
    );

    expect(String(new SensitiveString(CANARY, 'sensitive'))).toBe('[REGISTERED]');
    expect(String(new Sensitive(CANARY, 'sensitive'))).toBe('[REDACTED:sensitive]');
  });

  it('has no revocation guard, so the process lists do not reach it', () => {
    const base = new Sensitive(CANARY, 'sensitive', 'listed');
    const facade = new SensitiveString(CANARY, 'sensitive', 'listed');

    revokeByLabel('listed', 'rotated');

    expect(guardsOf(base)).toEqual([]);
    expect(base.reveal(undefined)).toBe(CANARY);
    expect(() => facade.reveal()).toThrow(RevokedSensitiveValueError);
  });

  it('has no kinds, so a guarded value crosses no wire and a guard field is unknown', () => {
    const value = new Sensitive(CANARY, 'sensitive', 't', {
      guards: [ttlGuard({ ttl: 60_000 })],
    });

    expect(caught(() => value.serialize(undefined))).toMatchObject({
      constructor: UnserializableGuardError,
      kinds: ['ttl'],
    });
    expect(() =>
      Sensitive.deserialize({
        __sensitive: true,
        klass: 'sensitive',
        value: CANARY,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      })
    ).toThrow(UnknownWireFieldError);
  });
});

describe('inspection markers', () => {
  it("reports the package's guards in the gate's order, whatever order they were given in", () => {
    vi.useFakeTimers({ now: 0 });
    const value = new Sensitive(CANARY, 'sensitive', 'm', {
      guards: [
        budgetGuard({ maxReveals: 1 }),
        ttlGuard({ ttl: 1_000 }),
        revocationGuard(new RevocationList()),
      ],
    });

    expect(util.inspect(value)).toBe('SensitiveString<sensitive:m> { [REDACTED:sensitive] }');

    value.reveal(undefined);
    vi.setSystemTime(1_000);
    // The base class has no revocation lists, so a label revocation would not
    // reach it; the value's own revocation latches its guard's cell.
    revoke(value, 'rotated', undefined);

    const shown = util.inspect(value);
    expect(shown).toBe(
      'SensitiveString<sensitive:m> { [REDACTED:sensitive] REVOKED EXPIRED EXHAUSTED }'
    );
    expect(shown).not.toContain(CANARY);
  });

  it('reports each marker once, for a derivative of two expired values', () => {
    vi.useFakeTimers({ now: 0 });
    const a = new SensitiveString('a', 'sensitive', 'a', { ttl: 1_000 });
    const b = new SensitiveString('b', 'sensitive', 'b', { ttl: 2_000 });
    const joined = a.concat(b);
    vi.setSystemTime(2_000);

    expect(util.inspect(joined)).toMatch(/\[REDACTED:sensitive\] EXPIRED }$/);
  });

  it('lets each package kind register one marker, and no other kind any', () => {
    expect(() => defineInspectMarker('ttl', () => ' FINE')).toThrow(/has a marker/);
    expect(() => defineInspectMarker('geo-fence', () => ' FINE')).toThrow(/not a package kind/);
  });
});

describe('bindSensitive()', () => {
  it('binds a class declared with extends, as createSensitive() binds its own', () => {
    class Token<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
      static {
        bindSensitive(this, {
          policies: { credential: { ...getPolicy('credential'), redact: () => '[TOKEN]' } },
          kinds: [ttlGuardKind],
        });
      }
    }

    const token = new Token(CANARY, 'credential', 't', { guards: [ttlGuard({ ttl: 60_000 })] });
    const derived = substring(token, 1, undefined, undefined);

    expect(String(token)).toBe('[TOKEN]');
    expect(Object.getPrototypeOf(derived)).toBe(Token.prototype);
    expect(token.serialize(undefined)).toHaveProperty('expiresAt');
    // The type refuses it too: a class not given sensitiveStringOptions takes `guards`.
    // @ts-expect-error ttl is SensitiveString's option
    expect(() => new Token(CANARY, 'credential', 't', { ttl: 1_000 })).toThrow(/'ttl'/);
  });

  it('refuses a class that does not extend Sensitive, and a bound one', () => {
    class Plain {}
    const Made = createSensitive();

    expect(() => bindSensitive(Plain as never)).toThrow('the class must extend Sensitive');
    expect(() => bindSensitive(Sensitive)).toThrow('the class must extend Sensitive');
    expect(() => bindSensitive(SensitiveString)).toThrow(/bound already/);
    expect(() => bindSensitive(Made)).toThrow(/bound already/);
  });

  // A subclass of a bound class reads that class's binding, so an instance of
  // `SensitiveString` always has its observers, its storage and the registry.
  it('refuses a subclass of a bound class', () => {
    class Quieter extends SensitiveString {}
    class Other extends createSensitive() {}

    expect(() => bindSensitive(Quieter)).toThrow(/extends a class that is/);
    expect(() => bindSensitive(Other)).toThrow(/extends a class that is/);
  });

  it('takes the options reader and the live registry only as the package made them', () => {
    class A extends Sensitive {}
    class B extends Sensitive {}

    expect(() => bindSensitive(A, { options: {} as never })).toThrow(
      "bindSensitive: options must be the package's option reader"
    );
    expect(() => bindSensitive(B, { options: optionGuards as never })).toThrow(/option reader/);
    expect(() => new LivePolicies(Symbol('policies'), {} as never)).toThrow(/made by the package/);
    expect(() => new OptionReader(Symbol('options'), () => undefined as never)).toThrow(
      /made by the package/
    );
  });
});

describe('registryPolicies and sensitiveStringOptions', () => {
  it('give a class from createSensitive() the registry, read live, and the options', () => {
    const Live = createSensitive({
      policies: registryPolicies,
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
    });
    const value = new Live(CANARY, 'sensitive', 'l', { ttl: 60_000 });

    registerPolicy(
      { ...getPolicy('sensitive'), redact: () => '[REGISTERED LATER]' },
      { overwrite: true }
    );

    expect(String(value)).toBe('[REGISTERED LATER]');
    expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['ttl']);
  });
});

// Type-level pins: each line below fails `pnpm typecheck` if the type it
// exercises regresses, which no runtime assertion would notice.
describe('the option types', () => {
  it('refuse SensitiveString options for a class that cannot read them, on every route', () => {
    const Lite = createSensitive();
    const options: SensitiveStringOptions = { maxReveals: 1 };

    // @ts-expect-error a variable typed SensitiveStringOptions, not only a literal
    expect(() => new Lite(CANARY, 'sensitive', 'l', options)).toThrow(/'maxReveals'/);
    // @ts-expect-error fromOptional takes the class's own options
    expect(() => Lite.fromOptional(CANARY, 'sensitive', 'l', { ttl: 1_000 })).toThrow(/'ttl'/);
    // @ts-expect-error fromBuffer too; this class has no storage, so it refuses either way
    expect(() => Lite.fromBuffer(Buffer.from(CANARY), 'sensitive', 'l', { ttl: 1 })).toThrow();
  });

  it('admit them for a class given the reader, on every route and in a subclass', () => {
    const Reader = createSensitive({
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind, budgetGuardKind],
    });
    class Sub extends Reader {}

    expect(new Sub(CANARY, 'sensitive', 'l', { ttl: 60_000 }).klass).toBe('sensitive');
    expect(Reader.fromOptional(CANARY, 'sensitive', 'l', { maxReveals: 2 })?.klass).toBe(
      'sensitive'
    );
  });

  it('keep the members an extend adds', () => {
    const Token = createSensitive({
      extend: (base) =>
        class Token<C extends SensitivityClass = 'credential'> extends base<C> {
          hello(): string {
            return 'hello';
          }
        },
    });

    expect(new Token(CANARY, 'credential', 't').hello()).toBe('hello');
  });

  it('admit them in a subclass an extend makes of a class given the reader', () => {
    const Reader = createSensitive({
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
      extend: (base) =>
        class Token<C extends SensitivityClass = 'credential'> extends base<C> {
          hello(): string {
            return 'hello';
          }
        },
    });
    const Plain = createSensitive({
      extend: (base) => class Token<C extends SensitivityClass = 'credential'> extends base<C> {},
    });

    const token = new Reader(CANARY, 'credential', 't', { ttl: 60_000 });
    expect(token.hello()).toBe('hello');
    expect(guardsOf(token).map(({ guard }) => guard.kind)).toEqual(['ttl']);
    // @ts-expect-error without the reader the subclass refuses them still
    expect(() => new Plain(CANARY, 'credential', 't', { ttl: 60_000 })).toThrow(/'ttl'/);
  });

  it('keep the reader in a config held in a variable that says it has one', () => {
    const annotated: CreateSensitiveWithOptions = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
    };
    const satisfied = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
    } satisfies CreateSensitiveOptions;
    const vague: CreateSensitiveOptions = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
    };

    const Annotated = createSensitive(annotated);
    const Satisfied = createSensitive(satisfied);
    expect(new Annotated(CANARY, 'sensitive', 'l', { ttl: 60_000 }).klass).toBe('sensitive');
    expect(new Satisfied(CANARY, 'sensitive', 'l', { ttl: 60_000 }).klass).toBe('sensitive');

    // A config that may or may not have the reader is typed as one without it:
    // the class takes the options at runtime, and the type refuses them.
    const Vague = createSensitive(vague);
    // @ts-expect-error the type cannot tell this class reads them
    expect(new Vague(CANARY, 'sensitive', 'l', { ttl: 60_000 }).klass).toBe('sensitive');
  });

  it('take undefined for every option, as an absent one', () => {
    const Plain = createSensitive({
      policies: undefined,
      kinds: undefined,
      observers: undefined,
      storage: undefined,
      options: undefined,
      revocations: undefined,
      extend: undefined,
    });

    expect(String(new Plain(CANARY, 'sensitive'))).not.toContain(CANARY);
    // @ts-expect-error an options reader left undefined is no reader
    expect(() => new Plain(CANARY, 'sensitive', 'l', { ttl: 1 })).toThrow(/'ttl'/);

    class Bound<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
      static {
        bindSensitive(this, {
          policies: undefined,
          kinds: undefined,
          observers: undefined,
          storage: undefined,
          options: undefined,
          revocations: undefined,
        });
      }
    }
    expect(String(new Bound(CANARY, 'sensitive'))).not.toContain(CANARY);
  });

  it('keep the type an extend gives its class, and never type it as the base', () => {
    // A subclass whose constructor fixes the label, and drops anything after it.
    const fixed = (base: SensitiveWithOptions) =>
      class Token<C extends SensitivityClass = 'credential'> extends base<C> {
        constructor(value: string, klass: C) {
          super(value, klass, 'token');
        }
      };

    const annotated: CreateSensitiveWithOptions = {
      options: sensitiveStringOptions,
      // @ts-expect-error a bare annotation would type the class as the base, ttl and all
      extend: fixed,
    };
    const annotatedPlain: CreateSensitiveOptions = {
      // @ts-expect-error nor would one without the reader, guards and all
      extend: (base: typeof Sensitive) =>
        class Token<C extends SensitivityClass = 'credential'> extends base<C> {
          constructor(value: string, klass: C) {
            super(value, klass, 'token');
          }
        },
    };
    void [annotated, annotatedPlain];

    const satisfied = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
      extend: fixed,
    } satisfies CreateSensitiveWithOptions<BoundClass>;
    const Fixed = createSensitive(satisfied);
    // @ts-expect-error the subclass's constructor takes two arguments, and the type says so
    const dropped = new Fixed(CANARY, 'credential', 'label', { ttl: 60_000 });
    expect(guardsOf(dropped)).toEqual([]);
    expect(dropped.label).toBe('token');

    const open = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
      extend: (base) => class Token<C extends SensitivityClass = 'credential'> extends base<C> {},
    } satisfies CreateSensitiveWithOptions<BoundClass>;
    const Open = createSensitive(open);
    const kept = new Open(CANARY, 'credential', 'label', { ttl: 60_000 });
    expect(guardsOf(kept).map(({ guard }) => guard.kind)).toEqual(['ttl']);

    const plain = {
      extend: (base) => class Token<C extends SensitivityClass = 'credential'> extends base<C> {},
    } satisfies CreateSensitiveOptions<BoundClass>;
    const Plain = createSensitive(plain);
    // @ts-expect-error without the reader the subclass is typed without the options
    expect(() => new Plain(CANARY, 'credential', 'label', { ttl: 1 })).toThrow(/'ttl'/);

    // With the reader, the plain form types the base the subclass extends as
    // one without the options, so it refuses at compile time what the runtime
    // takes. The docs name CreateSensitiveWithOptions<BoundClass> for this case.
    const narrowed = {
      options: sensitiveStringOptions,
      kinds: [ttlGuardKind],
      extend: (base) => class Token<C extends SensitivityClass = 'credential'> extends base<C> {},
    } satisfies CreateSensitiveOptions<BoundClass>;
    const Narrowed = createSensitive(narrowed);
    // @ts-expect-error typed without the options the reader gives the class
    const taken = new Narrowed(CANARY, 'credential', 'label', { ttl: 60_000 });
    expect(guardsOf(taken).map(({ guard }) => guard.kind)).toEqual(['ttl']);
  });

  it('admit them in a declared class bound with the reader and extending the base under its type', () => {
    class Token<
      C extends SensitivityClass = SensitivityClass,
    > extends (Sensitive as SensitiveWithOptions)<C> {
      static {
        bindSensitive(this, { options: sensitiveStringOptions, kinds: [ttlGuardKind] });
      }
    }
    class Plain<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
      static {
        bindSensitive(this, { options: sensitiveStringOptions, kinds: [ttlGuardKind] });
      }
    }

    const token = new Token(CANARY, 'credential', 't', { ttl: 60_000 });
    expect(token).toBeInstanceOf(Token);
    expect(guardsOf(token).map(({ guard }) => guard.kind)).toEqual(['ttl']);
    // @ts-expect-error declared over Sensitive itself, the type stays the base's
    expect(guardsOf(new Plain(CANARY, 'credential', 't', { ttl: 60_000 }))).toHaveLength(1);
  });

  it('type wrapFor() with the options of the class it wraps for', () => {
    const Lite = createSensitive();
    const Reader = createSensitive({ options: sensitiveStringOptions, kinds: [ttlGuardKind] });
    const lite = wrapFor(Lite);
    const reader = wrapFor(Reader);
    const facade = wrapFor(SensitiveString);
    const payload = { token: CANARY };

    expect(() =>
      // @ts-expect-error a class without the reader takes no ttl, by path
      lite.wrapSensitiveByPath(payload, { token: { klass: 'credential', options: { ttl: 1 } } })
    ).toThrow(/'ttl'/);
    expect(() =>
      lite.wrapSensitiveByClassification(
        payload,
        { fallback: 'credential' },
        // @ts-expect-error nor by classification
        { options: { maxReveals: 1 } }
      )
    ).toThrow(/'maxReveals'/);
    expect(
      lite.wrapSensitiveByPath(payload, { token: { klass: 'credential', options: { guards: [] } } })
        .token
    ).toBeInstanceOf(Lite);

    // A class that reads them takes them, typed and at runtime.
    for (const wrap of [reader, facade]) {
      expect(() =>
        wrap.wrapSensitiveByPath(payload, {
          token: { klass: 'credential', options: { ttl: 60_000 } },
        })
      ).not.toThrow();
    }
  });

  it('leave SensitiveString as 0.6.1 declared it, length and root exports included', () => {
    // An inherited constructor would make this 0.
    expect(SensitiveString.length).toBe(4);

    const options: SensitiveOptionsFromRoot = { guards: [] };
    const reader: SensitiveWithOptions | undefined = undefined;
    expect([options, reader]).toHaveLength(2);
  });
});

/**
 * An options object from another realm has that realm's `Object.prototype`
 * below it, which is not this realm's, so the walk passes it and met
 * `__defineGetter__`. Accepted and honoured before the check existed.
 */
describe('options from another realm', () => {
  const CANARY = 'LEAKED_REALM_CANARY_r4m1';

  it('are read, not refused for what their Object.prototype holds', () => {
    const options = vm.runInNewContext('({ ttl: 60000 })') as { ttl: number };
    const value = new SensitiveString(CANARY, 'credential', 'realm', options);

    expect(value.ttlRemaining()).toBeGreaterThan(0);
    expect(
      wrapSensitiveByPath(
        { a: CANARY },
        vm.runInNewContext(
          "({ a: { klass: 'credential', options: { ttl: 60000 } } })"
        ) as SensitiveFieldConfig
      ).a
    ).toBeInstanceOf(SensitiveString);
    expect(() =>
      refuseUnreadKeys(vm.runInNewContext('({ fields: {} })'), ['fields'], 'mine')
    ).not.toThrow();
  });

  it('still refuse an unread key of their own', () => {
    const options = vm.runInNewContext('({ ttl: 60000, expiresIn: 1 })') as object;

    expect(() => new SensitiveString(CANARY, 'credential', 'realm', options)).toThrow(
      /"expiresIn" is not an option/
    );
    expect(() =>
      refuseUnreadKeys(vm.runInNewContext('({ fields: {}, option: 1 })'), ['fields'], 'mine')
    ).toThrow(/"option"/);
  });
});
