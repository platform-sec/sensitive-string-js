/**
 * `createSensitive()`: a class bound to a frozen copy of its policies, and the
 * package's builders made for it.
 *
 * What is pinned here is the binding: which policies a value reads, that no
 * later write reaches them, which class the package builds a value under, and
 * that two bindings never meet in one value. The facade's side of each is in
 * `construction-and-wire-pins.test.ts`.
 */

import * as util from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import {
  registerPolicy,
  SensitiveString,
  type SensitivityClass,
  type SensitivityPolicy,
} from '../index.js';
import { st } from '../entry/template.js';
import { toWorkerPayload } from '../entry/worker.js';
import {
  createSensitive,
  type Sensitive as SensitiveType,
  policyOf,
} from '@platform-sec/sensitive-string-lite';
import { sealedStorage } from '@platform-sec/sensitive-string-lite/sealing';
import { templateFor } from '@platform-sec/sensitive-string-lite/template';
import { workerFor } from '@platform-sec/sensitive-string-lite/worker';
import { wrapFor } from '@platform-sec/sensitive-string-lite/wrap';
import { budgetGuard } from '@platform-sec/sensitive-string-lite/budget';
// Internal: the one construction point every deriving method routes through,
// whose own check is what a deriving method added later relies on.
import { deriveSensitiveString } from '../../../sensitive-lite/src/sensitive-string.js';
import { concat, map, substring } from '../../../sensitive-lite/src/strings.js';
import { resetPolicies } from '../testing.js';

const CANARY = 'LEAKED_SECRET_factory_7f3a91';

const marker = (tag: string) => (): string => `[${tag}]`;

function policy(name: 'sensitive' | 'credential', tag: string): SensitivityPolicy {
  return { name, redact: marker(tag) };
}

afterEach(() => {
  resetPolicies();
});

function renderings(value: SensitiveType<SensitivityClass>): string[] {
  return [String(value), JSON.stringify({ value }), util.inspect(value), `${String(value)}`];
}

describe('createSensitive', () => {
  it('runs the README example', () => {
    const ApiKey = createSensitive({
      policies: {
        credential: {
          name: 'credential',
          redact: () => '[api-key]',
          requireConstantTimeEquals: true,
          checkRevealAllowed: (ctx) => {
            if (!ctx) throw new Error('Context required for an API key');
          },
        },
      },
      extend: (Base) =>
        class ApiKey extends Base<'credential'> {
          constructor(value: string) {
            super(value, 'credential', 'api-key');
          }
        },
    });

    registerPolicy(policy('credential', 'REGISTRY'), { overwrite: true });
    const key = new ApiKey(CANARY);

    expect(String(key)).toBe('[api-key]');
    expect(() => key.reveal(undefined)).toThrow('Context required for an API key');
    expect(concat(key, '-x', { name: 'test' })).toBeInstanceOf(ApiKey);
    for (const output of renderings(key)) expect(output).not.toContain(CANARY);
  });

  describe('the policies a value reads', () => {
    it('renders with the given policy and never with the registry', () => {
      registerPolicy(policy('sensitive', 'REGISTRY'), { overwrite: true });
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });

      const bound = new Bound(CANARY, 'sensitive');
      const facade = new SensitiveString(CANARY, 'sensitive');

      expect(String(bound)).toBe('[BOUND]');
      expect(String(facade)).toBe('[REGISTRY]');
      for (const output of [...renderings(bound), ...renderings(facade)]) {
        expect(output).not.toContain(CANARY);
      }
    });

    it('fills a class it was not given from the built-in default, not the registry', () => {
      registerPolicy(policy('credential', 'REGISTRY'), { overwrite: true });
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });

      const credential = new Bound(CANARY, 'credential');

      expect(String(credential)).toBe('[REDACTED:credential]');
      expect(policyOf(credential).requireConstantTimeEquals).toBe(true);
    });

    it('with no options binds the built-in defaults', () => {
      registerPolicy(policy('sensitive', 'REGISTRY'), { overwrite: true });
      const Bound = createSensitive();
      const value = new Bound(CANARY, 'sensitive');

      expect(String(value)).toBe('[REDACTED:sensitive]');
    });

    it('keeps reading the copy after the caller changes the object it passed', () => {
      const given: SensitivityPolicy = { name: 'sensitive', redact: marker('BEFORE') };
      const Bound = createSensitive({ policies: { sensitive: given } });

      given.redact = (value) => value;
      given.checkRevealAllowed = () => {
        throw new Error('added later');
      };

      const value = new Bound(CANARY, 'sensitive');
      expect(String(value)).toBe('[BEFORE]');
      expect(value.reveal(undefined)).toBe(CANARY);
    });

    it('keeps reading the copy after registerPolicy() replaces the class', () => {
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });
      const before = new Bound(CANARY, 'sensitive');

      registerPolicy(policy('sensitive', 'REGISTRY'), { overwrite: true });

      expect(String(before)).toBe('[BOUND]');
      expect(String(new Bound(CANARY, 'sensitive'))).toBe('[BOUND]');
    });

    it('freezes the copy and its nested advisory', () => {
      const Bound = createSensitive({
        policies: {
          sensitive: {
            name: 'sensitive',
            redact: marker('BOUND'),
            advisory: { note: 'n' } as unknown as NonNullable<SensitivityPolicy['advisory']>,
          },
        },
      });
      const copy = policyOf(new Bound(CANARY, 'sensitive'));

      expect(copy.redact('x')).toBe('[BOUND]');
      expect(Object.isFrozen(copy.advisory)).toBe(true);
    });

    it("gives each factory its own marker pattern, not the caller's object", () => {
      const pattern = /\[BOUND\]/g;
      const Bound = createSensitive({
        policies: {
          sensitive: { name: 'sensitive', redact: marker('BOUND'), markerPattern: pattern },
        },
      });
      const copy = policyOf(new Bound(CANARY, 'sensitive'));

      expect(copy.markerPattern).not.toBe(pattern);
      expect(copy.markerPattern?.source).toBe(pattern.source);
      expect(copy.markerPattern?.flags).toBe(pattern.flags);
    });

    it("enforces the bound policy's checkRevealAllowed", () => {
      const Bound = createSensitive({
        policies: {
          credential: {
            name: 'credential',
            redact: marker('BOUND'),
            checkRevealAllowed: (ctx) => {
              if (ctx === null) throw new Error('context required by the bound policy');
              return undefined;
            },
          },
        },
      });

      const value = new Bound(CANARY, 'credential');
      expect(() => value.reveal(undefined)).toThrow('context required by the bound policy');
      expect(value.reveal({ name: 'test' })).toBe(CANARY);
      expect(new SensitiveString(CANARY, 'credential').reveal()).toBe(CANARY);
    });
  });

  describe('what it refuses', () => {
    it('refuses a key that is not a sensitivity class', () => {
      expect(() =>
        createSensitive({
          policies: { secret: policy('sensitive', 'X') } as never,
        })
      ).toThrow(/'secret' is not a sensitivity class/);
    });

    it('refuses a policy filed under a class it does not name', () => {
      expect(() => createSensitive({ policies: { credential: policy('sensitive', 'X') } })).toThrow(
        /the policy under 'credential' names 'sensitive'/
      );
    });

    it('refuses a redact that returns the value', () => {
      expect(() =>
        createSensitive({ policies: { sensitive: { name: 'sensitive', redact: (v) => v } } })
      ).toThrow(/must not return the original value/);
    });

    it('refuses a redact that embeds the value', () => {
      expect(() =>
        createSensitive({
          policies: { sensitive: { name: 'sensitive', redact: (v) => `<${v}>` } },
        })
      ).toThrow(/must not include the original value/);
    });

    it('refuses policies that are not an object', () => {
      expect(() => createSensitive({ policies: 'sensitive' as never })).toThrow(TypeError);
    });

    it('refuses an extend that is not a function', () => {
      expect(() => createSensitive({ extend: 'class' as never })).toThrow(
        /extend must be a function/
      );
    });

    it('refuses an extend that returns a class outside the bound one', () => {
      expect(() => createSensitive({ extend: () => SensitiveString })).toThrow(/subclass of it/);
      expect(() => createSensitive({ extend: () => ({}) as never })).toThrow(/subclass of it/);
    });
  });

  describe('extend', () => {
    function makeApiKey() {
      let constructed = 0;
      const ApiKey = createSensitive({
        policies: { credential: policy('credential', 'KEY') },
        extend: (Base) =>
          class ApiKey extends Base<'credential'> {
            constructor(value: string) {
              super(value, 'credential', 'api-key');
              constructed += 1;
            }

            get prefix(): string {
              return 'sk';
            }
          },
      });
      return { ApiKey, constructed: () => constructed };
    }

    it('returns the subclass, bound to the same policies', () => {
      const { ApiKey } = makeApiKey();
      const key = new ApiKey(CANARY);

      expect(key.prefix).toBe('sk');
      expect(key.label).toBe('api-key');
      expect(String(key)).toBe('[KEY]');
      expect(key.reveal(undefined)).toBe(CANARY);
    });

    it('builds a derivative under the subclass without running its constructor', () => {
      const { ApiKey, constructed } = makeApiKey();
      const key = new ApiKey(CANARY);
      const derived = map(key, (value) => value.toUpperCase(), undefined);

      expect(constructed()).toBe(1);
      expect(Object.getPrototypeOf(derived)).toBe(ApiKey.prototype);
      expect(String(derived)).toBe('[KEY]');
    });

    it('builds statics under the subclass without running its constructor', () => {
      const { ApiKey, constructed } = makeApiKey();
      const wire = new ApiKey(CANARY).serialize(undefined);
      const rebuilt = ApiKey.deserialize(wire);

      expect(constructed()).toBe(1);
      expect(Object.getPrototypeOf(rebuilt)).toBe(ApiKey.prototype);
      expect(rebuilt.label).toBe('api-key');
      expect(String(rebuilt)).toBe('[KEY]');
    });

    it('accepts an extend that returns the class it was given', () => {
      let given: unknown;
      const Bound = createSensitive({
        policies: { sensitive: policy('sensitive', 'BOUND') },
        extend: (Base) => {
          given = Base;
          return Base;
        },
      });

      expect(Bound).toBe(given);
      expect(String(new Bound(CANARY, 'sensitive'))).toBe('[BOUND]');
    });
  });

  describe('the class a value is built under', () => {
    it('makes each call a class of its own, extending the base', () => {
      const A = createSensitive();
      const B = createSensitive();
      const a = new A(CANARY, 'sensitive');

      expect(A).not.toBe(B);
      expect(a).not.toBeInstanceOf(B);
      expect(a).not.toBeInstanceOf(SensitiveString);
      expect(Object.getPrototypeOf(A)).toBe(Object.getPrototypeOf(SensitiveString));
    });

    it('builds a derivative, a static and a rebuilt copy under the bound class', () => {
      const Bound = createSensitive({
        policies: { sensitive: policy('sensitive', 'BOUND') },
        storage: sealedStorage,
      });
      const value = new Bound(CANARY, 'sensitive');

      const built = [
        substring(value, 1, undefined, undefined),
        map(value, (raw) => raw.toLowerCase(), undefined),
        concat(value, '-suffix', undefined),
        Bound.deserialize(value.serialize(undefined)),
        Bound.fromBuffer(Buffer.from(CANARY), 'sensitive'),
        Bound.fromOptional(CANARY, 'sensitive'),
      ];

      for (const result of built) {
        expect(Object.getPrototypeOf(result)).toBe(Bound.prototype);
        expect(String(result)).toBe('[BOUND]');
      }
    });

    it("rebuilds a facade value's wire form under the bound class", () => {
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });
      const rebuilt = Bound.deserialize(new SensitiveString(CANARY, 'sensitive').serialize());

      expect(Object.getPrototypeOf(rebuilt)).toBe(Bound.prototype);
      expect(String(rebuilt)).toBe('[BOUND]');
      expect(rebuilt.reveal(undefined)).toBe(CANARY);
    });

    it('builds a template under the class it was made for', () => {
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });
      const tag = templateFor(Bound)({ ctx: undefined });

      const plain = tag`id=${42}`;
      const derived = tag`token=${new Bound(CANARY, 'sensitive')}`;

      for (const result of [plain, derived]) {
        expect(Object.getPrototypeOf(result)).toBe(Bound.prototype);
        expect(String(result)).toBe('[BOUND]');
      }
      expect(derived.reveal(undefined)).toBe(`token=${CANARY}`);
    });

    it('builds a template under the bound class when made for a subclass', () => {
      const Sub = createSensitive({
        policies: { sensitive: policy('sensitive', 'SUB') },
        extend: (Base) => class Sub extends Base {},
      });
      const result = templateFor(Sub)({ ctx: undefined })`id=${42}`;

      expect(Object.getPrototypeOf(result)).toBe(Sub.prototype);
      expect(String(result)).toBe('[SUB]');
    });

    it('wraps under the class the wrappers were made for', () => {
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });
      const { wrapSensitiveByPath, wrapSensitiveByClassification } = wrapFor(Bound);

      const byPath = wrapSensitiveByPath({ password: CANARY }, { password: 'sensitive' });
      const byClass = wrapSensitiveByClassification(
        { token: CANARY },
        { fields: { token: 'sensitive' } }
      );

      for (const result of [byPath.password, byClass.token] as unknown[]) {
        expect(Object.getPrototypeOf(result)).toBe(Bound.prototype);
        expect(String(result)).toBe('[BOUND]');
      }
      expect(JSON.stringify([byPath, byClass])).not.toContain(CANARY);
    });

    it('receives a worker payload under the class the receiver was made for', () => {
      const Bound = createSensitive({ policies: { sensitive: policy('sensitive', 'BOUND') } });
      const payload = toWorkerPayload({ token: new SensitiveString(CANARY, 'sensitive') });

      const { values } = workerFor(Bound).fromWorkerPayload<{ token: SensitiveType }>(payload);

      expect(Object.getPrototypeOf(values.token)).toBe(Bound.prototype);
      expect(String(values.token)).toBe('[BOUND]');
      expect(values.token.reveal(undefined)).toBe(CANARY);
    });
  });

  describe('two bindings never meet in one value', () => {
    it('refuses concat across factories before reading either side', () => {
      const audited: string[] = [];
      const A = createSensitive({ policies: { sensitive: policy('sensitive', 'A') } });
      const B = createSensitive({ policies: { sensitive: policy('sensitive', 'B') } });
      const a = new A(CANARY, 'sensitive', 'a', { guards: [budgetGuard({ maxReveals: 1 })] });
      const b = new B(CANARY, 'sensitive', 'b', { guards: [budgetGuard({ maxReveals: 1 })] });
      const ctx = {
        name: 'test',
        auditReveal: (value: { label?: string | undefined }) => {
          audited.push(value.label ?? '?');
        },
      };

      expect(() => concat(a, b, ctx)).toThrow(/two different factories/);
      expect(audited).toEqual([]);
      expect(a.revealCount).toBe(0);
      expect(b.revealCount).toBe(0);
    });

    it('refuses concat between a factory value and a facade value, both ways', () => {
      const A = createSensitive();
      const a = new A(CANARY, 'sensitive');
      const facade = new SensitiveString(CANARY, 'sensitive');

      expect(() => concat(a, facade, undefined)).toThrow(/two different factories/);
      expect(() => facade.concat(a)).toThrow(/two different factories/);
    });

    it('refuses mixed sources at the construction point every derivation uses', () => {
      const A = createSensitive();
      const a = new A(CANARY, 'sensitive');
      const facade = new SensitiveString(CANARY, 'sensitive');

      expect(() => deriveSensitiveString('x', 'sensitive', undefined, [a, facade])).toThrow(
        /two different factories/
      );
      expect(() => deriveSensitiveString('x', 'sensitive', undefined, [facade, a])).toThrow(
        /two different factories/
      );
    });

    it('accepts concat within one factory, subclass included', () => {
      const Sub = createSensitive({
        policies: { sensitive: policy('sensitive', 'SUB') },
        extend: (Base) => class Sub extends Base {},
      });
      const joined = concat(new Sub('a', 'sensitive'), new Sub('b', 'sensitive'), undefined);

      expect(joined.reveal(undefined)).toBe('ab');
      expect(String(joined)).toBe('[SUB]');
    });

    it("refuses a template made for one class interpolating another class's value, before revealing it", () => {
      const A = createSensitive();
      const value = new SensitiveString(CANARY, 'sensitive', 'facade', { maxReveals: 1 });

      expect(() => templateFor(A)({ ctx: undefined })`token=${value}`).toThrow(
        /two different factories/
      );
      expect(value.revealCount).toBe(0);
    });

    it('refuses the facade template interpolating a factory value', () => {
      const A = createSensitive();

      expect(() => st`token=${new A(CANARY, 'sensitive')}`).toThrow(/two different factories/);
    });
  });
});
