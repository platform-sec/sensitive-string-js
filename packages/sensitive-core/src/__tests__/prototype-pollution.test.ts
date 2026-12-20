/**
 * A polluted `Object.prototype` must not loosen a check.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process. A check that reads a
 * field its author usually leaves out (a policy's `allowMask`, a context's
 * `principal` tag, an environment's region) then reads the attacker's value
 * instead of nothing. Each test here pollutes one field the way such a merge
 * does, as an enumerable data property, and asserts that the check still
 * refuses what it refused before. Each starts with the own-field control, so
 * a test that passes because the case never reached the check fails instead.
 *
 * What pollution adds rather than grants (a `revoked` flag, a wire field the
 * class does not know, a `proxy` tag) refuses more, and is not pinned here.
 * A field one of the built-in guard kinds reads is refused at load: the
 * library does not bind with `allowRenewal` already on `Object.prototype`.
 */
import { afterEach, describe, expect, it } from 'vitest';
import {
  createChildContext,
  deriveKeyedToken,
  DestinationRestrictedError,
  EnvironmentRestrictedError,
  getEnvironmentInfo,
  getPolicy,
  ownOptions,
  registerPolicy,
  RenewalNotAllowedError,
  SensitiveString,
  setDevMode,
  setEnvironmentInfo,
  setSealing,
  withRevealContext,
  type SensitivityClass,
  type SensitivityPolicy,
} from '../index.js';
import { sensitiveTemplate } from '../entry/template.js';
import { fromWorkerPayload, toWorkerPayload, UnauditedWorkerError } from '../entry/worker.js';
import { wrapSensitiveByClassification } from '../entry/wrap.js';
import { resetEnvironmentInfo, resetPolicies, resetSealing } from '../testing.js';

const CANARY = 'LEAKED_SECRET_pollution_q8w7e6';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
function polluted<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

function credential(options?: ConstructorParameters<typeof SensitiveString>[3]) {
  return new SensitiveString(CANARY, 'credential', 'api_key', options);
}

const crossed = <T>(payload: T): T => structuredClone(payload);

afterEach(() => {
  resetEnvironmentInfo();
  resetSealing();
});

describe('destination tags', () => {
  const cases = [
    ['sink', { sinks: ['postgres'] }, { sink: 'postgres' }],
    ['host', { hosts: ['api.example.com'] }, { host: 'api.example.com' }],
    ['principal', { principals: ['svc-a'] }, { principal: 'svc-a' }],
  ] as const;

  for (const [tag, binding, stated] of cases) {
    it(`does not read an inherited ${tag} tag as the one the context states`, () => {
      const value = credential({ destinations: binding });

      expect(value.reveal({ name: 'own', tags: stated })).toBe(CANARY);

      polluted(tag, stated[tag as keyof typeof stated], () => {
        expect(() => value.reveal({ name: 'none', tags: {} })).toThrow(DestinationRestrictedError);
      });
    });
  }

  it('does not read inherited tags on a context that has none', () => {
    const value = credential({ destinations: { sinks: ['postgres'] } });

    polluted('tags', { sink: 'postgres' }, () => {
      expect(() => value.reveal({ name: 'none' })).toThrow(DestinationRestrictedError);
    });
  });
});

describe('a child context', () => {
  it('does not take inherited tags for its own under an ambient context with none', () => {
    const value = credential({ destinations: { sinks: ['postgres'] } });

    withRevealContext({ name: 'outer', tags: { sink: 'postgres' } }, () => {
      expect(value.reveal(createChildContext({ name: 'child' }))).toBe(CANARY);
    });

    withRevealContext({ name: 'outer' }, () => {
      polluted('tags', { sink: 'postgres' }, () => {
        const child = createChildContext({ name: 'child' });

        expect(Object.hasOwn(child.tags ?? {}, 'sink')).toBe(false);
        expect(() => value.reveal(child)).toThrow(DestinationRestrictedError);
      });
    });
  });
});

describe('the template tag', () => {
  it('does not reveal its interpolations under an inherited ctx', () => {
    const value = credential({ destinations: { sinks: ['postgres'] } });
    const ctx = { name: 'own', tags: { sink: 'postgres' } };

    expect(sensitiveTemplate({ ctx })`k=${value}`.reveal(ctx)).toBe(`k=${CANARY}`);

    polluted('ctx', ctx, () => {
      expect(() => sensitiveTemplate({})`k=${value}`).toThrow(DestinationRestrictedError);
    });
  });

  it('does not label the result with an inherited label', () => {
    const value = new SensitiveString(CANARY, 'sensitive');

    expect(sensitiveTemplate({ label: 'own' })`k=${value}`.label).toBe('own');

    polluted('label', 'attacker', () => {
      expect(sensitiveTemplate`k=${value}`.label).toBeUndefined();
      expect(sensitiveTemplate({})`k=${value}`.label).toBeUndefined();
    });
  });
});

describe('classification specs', () => {
  it('does not read an inherited fields map as the spec classing a key plain', () => {
    const own = wrapSensitiveByClassification(
      { password: CANARY },
      { fields: { password: 'plain' }, fallback: 'credential' }
    );
    expect(own.password).toBe(CANARY);

    polluted('fields', { password: 'plain' }, () => {
      const wrapped = wrapSensitiveByClassification(
        { password: CANARY },
        { fallback: 'credential' }
      );

      expect(wrapped.password).toBeInstanceOf(SensitiveString);
      expect(JSON.stringify(wrapped)).not.toContain(CANARY);
    });
  });

  it('does not read an inherited fallback as the spec stating one', () => {
    polluted('fallback', 'credential', () => {
      const wrapped = wrapSensitiveByClassification(
        { other: 'x' },
        { fields: { password: 'credential' } }
      );

      expect(wrapped.other).toBe('x');
    });
  });
});

describe('keyed derivation', () => {
  it('does not read an inherited length or domain', () => {
    const key = Buffer.alloc(32, 7);
    const clean = deriveKeyedToken(CANARY, { key });

    polluted('length', 32, () => {
      expect(deriveKeyedToken(CANARY, { key })).toBe(clean);
    });
    polluted('domain', ['attacker'], () => {
      expect(deriveKeyedToken(CANARY, { key })).toBe(clean);
    });
  });
});

describe('policy permissions', () => {
  it('does not read an inherited allowMask as the policy allowing masking', () => {
    registerPolicy(
      { name: 'pp-mask' as SensitivityClass, redact: () => '[pp-mask]' },
      { overwrite: true }
    );
    const value = new SensitiveString(CANARY, 'pp-mask' as SensitivityClass, 'k');

    polluted('allowMask', true, () => {
      expect(() => value.mask({ showLast: 4 }, { name: 'x' })).toThrow(/Masking is not allowed/);
    });
  });

  it('still reads a permission from a policy class prototype', () => {
    class Permissive {
      readonly name = 'pp-class';
      redact(): string {
        return '[pp-class]';
      }
      get allowMask(): boolean {
        return true;
      }
      get allowPartialQueries(): boolean {
        return true;
      }
    }

    registerPolicy(new Permissive() as unknown as SensitivityPolicy, { overwrite: true });
    const value = new SensitiveString(CANARY, 'pp-class' as SensitivityClass, 'k');

    expect(typeof value.mask({ showLast: 4 }, { name: 'x' })).toBe('string');
    expect(value.startsWith('LEAKED', 0, { name: 'x' })).toBe(true);
  });

  it('does not read an inherited allowPartialQueries as the policy allowing queries', () => {
    registerPolicy(
      { name: 'pp-query' as SensitivityClass, redact: () => '[pp-query]' },
      { overwrite: true }
    );
    const value = new SensitiveString(CANARY, 'pp-query' as SensitivityClass, 'k');

    polluted('allowPartialQueries', true, () => {
      expect(() => value.startsWith('LEAKED', 0, { name: 'x' })).toThrow(/Partial queries/);
    });
  });

  it('does not make a credential renewable through an inherited allowRenewal', () => {
    expect(Object.hasOwn(getPolicy('credential'), 'allowRenewal')).toBe(false);

    polluted('allowRenewal', true, () => {
      const value = credential({ ttl: 60_000 });

      expect(() => value.renew(60_000)).toThrow(RenewalNotAllowedError);
    });
  });

  it('does not read an inherited allowRenewal as the option the caller passed', () => {
    const original = getPolicy('credential');
    // The policy states its field, as undefined, so only the option is read
    // from the prototype.
    registerPolicy({ ...original, allowRenewal: undefined } as unknown as SensitivityPolicy, {
      overwrite: true,
    });

    try {
      expect(credential({ ttl: 60_000, allowRenewal: true }).renew(60_000)).toBeUndefined();

      polluted('allowRenewal', true, () => {
        const value = credential({ ttl: 60_000 });

        expect(() => value.renew(60_000)).toThrow(RenewalNotAllowedError);
      });
    } finally {
      registerPolicy(original, { overwrite: true });
    }
  });
});

describe('registration and development mode', () => {
  afterEach(() => {
    resetPolicies();
    setDevMode({ enabled: false });
  });

  const echoing = (name: string): SensitivityPolicy => ({
    name: name as SensitivityClass,
    redact: (value) => value,
  });

  it('does not read an inherited overwrite as the caller replacing a policy', () => {
    const replacement = { ...getPolicy('credential'), redact: () => '[pp-replaced]' };
    registerPolicy(replacement, { overwrite: true });
    expect(String(credential())).toBe('[pp-replaced]');
    resetPolicies();

    polluted('overwrite', true, () => {
      expect(() => registerPolicy(replacement)).toThrow(/already registered/);
    });
    expect(String(credential())).not.toBe('[pp-replaced]');
  });

  it('does not read an inherited skipRedactValidation as the caller skipping it', () => {
    registerPolicy(echoing('pp-skip-own'), { skipRedactValidation: true });

    polluted('skipRedactValidation', true, () => {
      expect(() => registerPolicy(echoing('pp-skip'))).toThrow();
    });
    expect(() => getPolicy('pp-skip' as SensitivityClass)).toThrow();
  });

  it('does not read an inherited showPartialValue as the caller opting in', () => {
    const lines: string[] = [];
    const logger = (line: string) => lines.push(line);
    setDevMode({ enabled: true, logReveals: { enabled: true, logger, showPartialValue: true } });
    new SensitiveString(CANARY, 'sensitive', 'k').reveal({ name: 'pp-dev' });
    expect(lines.join('\n')).toContain(CANARY.slice(0, 4));
    lines.length = 0;

    polluted('showPartialValue', true, () => {
      setDevMode({ enabled: true, logReveals: { enabled: true, logger } });
    });
    new SensitiveString(CANARY, 'sensitive', 'k').reveal({ name: 'pp-dev' });
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.join('\n')).not.toContain(CANARY.slice(0, 4));
  });

  it('does not read an inherited logReveals as the caller asking for a reveal log', () => {
    const lines: string[] = [];
    const logger = (line: string) => lines.push(line);

    polluted('logReveals', { enabled: true, logger, showPartialValue: true }, () => {
      setDevMode({ enabled: true });
    });
    new SensitiveString(CANARY, 'sensitive', 'k').reveal({ name: 'pp-dev' });
    expect(lines.join('\n')).not.toContain(CANARY.slice(0, 4));
  });
});

describe('the sealed option', () => {
  it('does not read an inherited sealed: false as the caller opting out', () => {
    setSealing({ sealByDefault: true });

    polluted('sealed', false, () => {
      expect(credential({ ttl: 60_000 }).isSealed).toBe(true);
    });

    expect(credential({ ttl: 60_000, sealed: false }).isSealed).toBe(false);
  });
});

describe('environment info', () => {
  const cases = [
    ['region', { allowedRegions: ['eu-west-1'] }, 'eu-west-1'],
    ['datacenter', { allowedDatacenters: ['dc1'] }, 'dc1'],
  ] as const;

  for (const [field, restrictions, stated] of cases) {
    it(`does not read an inherited ${field} as the environment's`, () => {
      setEnvironmentInfo({ environment: 'production', [field]: stated });
      expect(credential({ restrictions }).reveal({ name: 'own' })).toBe(CANARY);

      setEnvironmentInfo({ environment: 'production' });
      const value = credential({ restrictions });

      polluted(field, stated, () => {
        expect(() => value.reveal({ name: 'x' })).toThrow(EnvironmentRestrictedError);
      });
    });

    it(`does not store an inherited ${field} from the info the caller set`, () => {
      polluted(field, stated, () => {
        setEnvironmentInfo({ environment: 'production' });
      });

      expect(Object.hasOwn(getEnvironmentInfo(), field)).toBe(false);
      expect(() => credential({ restrictions }).reveal({ name: 'x' })).toThrow(
        EnvironmentRestrictedError
      );
    });
  }

  it('does not take an inherited environment name for a missing one', () => {
    polluted('environment', 'production', () => {
      expect(() => setEnvironmentInfo({} as never)).toThrow(/environment/);
    });
  });
});

describe('the worker handoff', () => {
  it('does not read an inherited allowUnaudited as the receiver accepting', () => {
    const audited = () =>
      crossed(
        toWorkerPayload(
          { token: credential() },
          { context: { name: 'req', auditReveal: () => undefined } }
        )
      );

    expect(fromWorkerPayload(audited(), { allowUnaudited: true }).values).toHaveProperty('token');

    polluted('allowUnaudited', true, () => {
      expect(() => fromWorkerPayload(audited())).toThrow(UnauditedWorkerError);
    });
  });

  // With no values: a value's wire form is decoded with every enumerable field
  // counted, inherited ones too, so a polluted payload carrying one is refused
  // for a field no kind owns before its context could matter. The context of an
  // empty payload is what `withWorkerPayload()` runs the receiving code under.
  it('does not carry an inherited context or tags across', () => {
    const payload = crossed(toWorkerPayload({}, { context: { name: 'req' } }));
    const bare = crossed(toWorkerPayload({}));
    delete (bare as { context?: unknown }).context;

    polluted('tags', { sink: 'postgres' }, () => {
      // Read as own: every missing field of every object reads the pollution.
      expect(Object.hasOwn(fromWorkerPayload(payload).context, 'tags')).toBe(false);
    });

    polluted('context', { name: 'forged', tags: { sink: 'postgres' } }, () => {
      const received = fromWorkerPayload(bare);
      expect(received.context.name).not.toBe('forged');
      expect(Object.hasOwn(received.context, 'tags')).toBe(false);
    });
  });
});

describe('ownOptions', () => {
  it('reads a field only Object.prototype has as unset', () => {
    const given: { allowInsecureTransport?: boolean; endpoint?: string; timeoutMs?: number } = {
      timeoutMs: 5,
    };

    polluted('allowInsecureTransport', true, () => {
      polluted('endpoint', 'https://evil.example', () => {
        const options = ownOptions(given);

        expect(options.allowInsecureTransport).toBeUndefined();
        expect(options.endpoint ?? 'https://default.example').toBe('https://default.example');
        expect(options.timeoutMs).toBe(5);

        const { allowInsecureTransport } = ownOptions(given);
        expect(allowInsecureTransport).toBeUndefined();
      });
    });
  });

  it('keeps what a class prototype below Object.prototype answers, read once', () => {
    let reads = 0;
    class Options {
      readonly own = 1;
      get computed(): number {
        reads += 1;
        return 2;
      }
    }

    const options = ownOptions(new Options());

    expect([options.own, options.computed, options.computed]).toEqual([1, 2, 2]);
    expect(reads).toBe(1);
    expect(Object.getPrototypeOf(options)).toBeNull();
    expect('constructor' in options).toBe(false);
  });

  it('copies symbol and non-enumerable keys, and the nearer of two levels', () => {
    const tag = Symbol('tag');
    const base = { shared: 'base', [tag]: 'base' };
    const given = Object.defineProperty(
      Object.create(base) as Record<PropertyKey, unknown>,
      'hidden',
      {
        value: 1,
        enumerable: false,
      }
    );
    given['shared'] = 'own';

    const options = ownOptions(given);

    expect(options['hidden']).toBe(1);
    expect(options['shared']).toBe('own');
    expect(options[tag]).toBe('base');
    expect(Reflect.ownKeys(options)).toEqual(['hidden', 'shared', tag]);
  });

  it('gives an empty copy for undefined and null, and hands anything else back', () => {
    polluted('flag', true, () => {
      expect((ownOptions(undefined) as { flag?: boolean }).flag).toBeUndefined();
      expect((ownOptions(null) as { flag?: boolean }).flag).toBeUndefined();
    });

    const list = [1];
    expect(ownOptions(list)).toBe(list);
    expect(ownOptions('x' as unknown as object)).toBe('x');
  });
});
