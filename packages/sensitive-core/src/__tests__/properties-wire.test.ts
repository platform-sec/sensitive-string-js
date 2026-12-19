/**
 * Property-based tests of the wire: `SensitiveString.deserialize()`, the same
 * method on a class from `createSensitive()` given a caller's guard kind, and
 * `fromWorkerPayload()` on structured-clone copies of a payload.
 *
 * Every payload starts as a real `serialize()` result (or a real
 * `toWorkerPayload()` result) of a value with a random label, deadline,
 * destination bindings and environment restrictions, and is then mutated:
 * fields added, removed, retyped, inherited, written through a JSON
 * `"__proto__"` key, or the whole object given a null prototype.
 *
 * The invariants, for every call:
 * - a value comes back, or an error of a class the package documents;
 * - a value that comes back carries every constraint its payload stated
 *   (deadline, revocation, destinations, restrictions, a caller kind's field),
 *   and a field no kind of the class owns is refused, never ignored;
 * - no built-in prototype changes.
 *
 * `it.fails` pins a defect: see the note at the top of
 * properties-walkers.test.ts.
 */

import fc from 'fast-check';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  SensitiveString,
  SensitiveStringError,
  UnknownWireFieldError,
  setEnvironmentInfo,
  type RevealContext,
} from '../index.js';
import { fromWorkerPayload, toWorkerPayload } from '../entry/worker.js';
import {
  createSensitive,
  defineGuard,
  guardsOf,
  type GuardKind,
  type GuardSpec,
} from '@platform-sec/sensitive-string-lite';
import {
  changedPrototypes,
  snapshotPrototypes,
  type PrototypeSnapshot,
} from './fixtures/prototype-snapshot.js';
import { propertyParams } from './fixtures/property-params.js';
import {
  PACKAGE_KIND_FIELDS,
  WIRE_ENVIRONMENT,
  WIRE_TAGS,
  baseSpecArb,
  mutate,
  mutationsArb,
  stated,
  type BaseSpec,
  type Mutation,
} from './fixtures/wire-arbitraries.js';
import { resetEnvironmentInfo } from '../testing.js';

const CANARY = 'LEAKED_SECRET_abc123xyz';
const SEED = 0x5eed_0001;
const RUNS = 400;

const CTX: RevealContext = { name: 'properties-wire', tags: { ...WIRE_TAGS } };

type AnyValue = { readonly klass: string; readonly label?: string | undefined };

function kindsOf(value: object): string[] {
  return guardsOf(value as Parameters<typeof guardsOf>[0]).map(({ guard }) => guard.kind);
}

function buildPayload(spec: BaseSpec): Record<string, unknown> {
  const value = new SensitiveString(CANARY, 'credential', spec.label, {
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.destinations !== undefined ? { destinations: spec.destinations } : {}),
    ...(spec.restrictions !== undefined ? { restrictions: spec.restrictions } : {}),
  });
  return { ...value.serialize(CTX) };
}

/** An error the package documents for a refused payload, and nothing else. */
function expectDocumentedRefusal(error: unknown): void {
  expect(error).toBeInstanceOf(Error);
  const documented =
    error instanceof SensitiveStringError ||
    (error as Error).constructor === Error ||
    error instanceof TypeError ||
    (error instanceof RangeError && !/call stack/i.test(error.message));
  expect(documented, `undocumented ${(error as Error).constructor.name}`).toBe(true);
  expect((error as Error).message).not.toContain(CANARY);
}

/** Whether a deserialized value carries what the payload stated. */
function expectConstraintsCarried(
  payload: object,
  value: AnyValue,
  kindFields: readonly string[]
): void {
  const said = stated(payload, kindFields);
  const kinds = kindsOf(value);

  expect(said.unknown, 'a field no kind owns was accepted').toEqual([]);

  if (said.expiresAt !== undefined) {
    // A deadline that was not a string would have been refused.
    const deadline = (value as unknown as { expiresAt: Date | undefined }).expiresAt;
    expect(deadline, 'the deadline was dropped').toBeInstanceOf(Date);
    expect(deadline!.getTime()).toBeLessThanOrEqual(new Date(said.expiresAt as string).getTime());
  }
  if (said.revoked) {
    expect((value as unknown as { isRevoked: boolean }).isRevoked, 'revocation dropped').toBe(true);
  }
  if (said.destinations) expect(kinds, 'destinations dropped').toContain('destination');
  if (said.restrictions) expect(kinds, 'restrictions dropped').toContain('environment');
}

let before: PrototypeSnapshot;

beforeAll(() => {
  setEnvironmentInfo({ ...WIRE_ENVIRONMENT });
});

afterAll(() => {
  resetEnvironmentInfo();
});

beforeEach(() => {
  before = snapshotPrototypes();
});

afterEach(() => {
  expect(changedPrototypes(before, snapshotPrototypes())).toEqual([]);
});

const params = <T>(numRuns = RUNS): fc.Parameters<T> => propertyParams<T>(SEED, numRuns);

describe('SensitiveString.deserialize(), generated payloads', () => {
  it('round-trips every generated value with its constraints', () => {
    fc.assert(
      fc.property(baseSpecArb, (spec) => {
        const payload = buildPayload(spec);
        const value = SensitiveString.deserialize(payload);
        expectConstraintsCarried(payload, value, PACKAGE_KIND_FIELDS);
        expect(value.label).toBe(spec.label);
        expect(value.reveal(CTX)).toBe(CANARY);
      }),
      params()
    );
  });

  it('returns a value carrying every stated constraint, or refuses with a documented error', () => {
    fc.assert(
      fc.property(baseSpecArb, mutationsArb(false), (spec, mutations) => {
        const payload = mutate(buildPayload(spec), mutations);
        let value: AnyValue;
        try {
          value = SensitiveString.deserialize(payload);
        } catch (error) {
          expectDocumentedRefusal(error);
          return;
        }
        expectConstraintsCarried(payload, value, PACKAGE_KIND_FIELDS);
      }),
      params()
    );
  });

  it('refuses every non-object and every object without the marker', () => {
    fc.assert(
      fc.property(fc.anything(), (input) => {
        const marked =
          typeof input === 'object' &&
          input !== null &&
          (input as Record<string, unknown>)['__sensitive'] === true;
        fc.pre(!marked);
        expect(() => SensitiveString.deserialize(input)).toThrow(Error);
      }),
      params()
    );
  });
});

// ---------------------------------------------------------------------------
// A class from createSensitive() with a caller's guard kind
// ---------------------------------------------------------------------------

const regionsOf = new WeakMap<object, readonly string[]>();

function fence(regions: readonly string[]): GuardSpec {
  return defineGuard('custom', 'geo-fence', (handle) => {
    regionsOf.set(handle, regions);
    return {
      check(access, ctx) {
        const region = ctx?.tags?.['region'];
        if (access === 'expose' && (typeof region !== 'string' || !regions.includes(region))) {
          throw new Error('outside the fence');
        }
      },
    };
  });
}

const geoKind: GuardKind = {
  kind: 'geo-fence',
  fields: ['geoFences'],
  policyFields: [],
  shape: (specs) => specs,
  encode: (guards) => ({ geoFences: guards.map((guard) => regionsOf.get(guard)) }),
  decode: (wire) => {
    const fences = wire['geoFences'];
    if (
      !Array.isArray(fences) ||
      fences.length === 0 ||
      !fences.every(
        (list) => Array.isArray(list) && list.length > 0 && list.every((r) => typeof r === 'string')
      )
    ) {
      throw new TypeError('geoFences must be a non-empty list of non-empty region lists');
    }
    return fences.map((list: string[]) => fence(list));
  },
};

const Regional = createSensitive({ kinds: [geoKind] });

describe('a factory class with a caller guard kind, generated payloads', () => {
  const fencedArb = fc.option(
    // Every fence admits 'eu', the region the payload is serialized under.
    fc.array(
      fc.subarray(['us', 'ap']).map((others) => ['eu', ...others]),
      { minLength: 1, maxLength: 2 }
    ),
    { nil: undefined }
  );

  it('carries geoFences or refuses, and refuses every field it has no kind for', () => {
    fc.assert(
      fc.property(fencedArb, mutationsArb(false), (fences, mutations) => {
        const value = new Regional(CANARY, 'credential', 'geo', {
          guards: (fences ?? []).map((list) => fence(list)),
        });
        const payload = mutate(
          { ...value.serialize({ name: 't', tags: { region: 'eu' } }) },
          mutations
        );
        let rebuilt: AnyValue;
        try {
          rebuilt = Regional.deserialize(payload);
        } catch (error) {
          expectDocumentedRefusal(error);
          return;
        }
        const said = stated(payload, ['geoFences']);
        expect(said.unknown, 'a field no kind owns was accepted').toEqual([]);
        const hasFences =
          'geoFences' in payload && (payload as Record<string, unknown>)['geoFences'] !== undefined;
        if (hasFences) expect(kindsOf(rebuilt)).toContain('geo-fence');
      }),
      params()
    );
  });

  it('refuses every package kind field, since the class was given none of those kinds', () => {
    fc.assert(
      fc.property(fc.constantFrom(...PACKAGE_KIND_FIELDS), fc.jsonValue(), (field, value) => {
        const payload = { __sensitive: true, klass: 'credential', value: CANARY, [field]: value };
        expect(() => Regional.deserialize(payload)).toThrow(UnknownWireFieldError);
      }),
      params(100)
    );
  });
});

// ---------------------------------------------------------------------------
// fromWorkerPayload()
// ---------------------------------------------------------------------------

type ContainerMutation =
  | { readonly op: 'audited'; readonly value: unknown }
  | { readonly op: 'consumed'; readonly value: unknown }
  | { readonly op: 'dropAudited' };

function containerArb(values: fc.Arbitrary<unknown>): fc.Arbitrary<readonly ContainerMutation[]> {
  return fc.array(
    fc.oneof(
      values.map((value): ContainerMutation => ({ op: 'audited', value })),
      fc
        .constantFrom<unknown>(true, undefined)
        .map((value): ContainerMutation => ({ op: 'consumed', value })),
      fc.constant<ContainerMutation>({ op: 'dropAudited' })
    ),
    { maxLength: 2 }
  );
}

function buildWorkerPayload(
  spec: BaseSpec,
  audited: boolean,
  valueMutations: readonly Mutation[],
  containerMutations: readonly ContainerMutation[]
): Record<string, unknown> {
  const value = new SensitiveString(CANARY, 'credential', spec.label, {
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.destinations !== undefined ? { destinations: spec.destinations } : {}),
    ...(spec.restrictions !== undefined ? { restrictions: spec.restrictions } : {}),
  });
  const context: RevealContext = {
    ...CTX,
    ...(audited ? { auditReveal: () => undefined } : {}),
  };
  const payload = structuredClone(
    toWorkerPayload({ tok: value }, { context })
  ) as unknown as Record<string, unknown>;
  const values = payload['values'] as Record<string, unknown>;
  values['tok'] = structuredClone(mutate(values['tok'] as object, valueMutations));

  for (const mutation of containerMutations) {
    if (mutation.op === 'dropAudited') delete payload['audited'];
    else payload[mutation.op] = mutation.value;
  }

  return payload;
}

describe('fromWorkerPayload(), generated payloads', () => {
  it('rebuilds with every stated constraint, or refuses with a SensitiveStringError', () => {
    fc.assert(
      fc.property(
        baseSpecArb,
        fc.boolean(),
        mutationsArb(false),
        containerArb(fc.boolean()),
        (spec, audited, valueMutations, containerMutations) => {
          const payload = buildWorkerPayload(spec, audited, valueMutations, containerMutations);
          const wire = structuredClone((payload['values'] as Record<string, object>)['tok']!);
          const auditedFlag = payload['audited'];
          let received: { values: { tok: AnyValue } };
          try {
            received = fromWorkerPayload<{ tok: SensitiveString }>(payload);
          } catch (error) {
            expect(error).toBeInstanceOf(SensitiveStringError);
            expect((error as Error).message).not.toContain(CANARY);
            return;
          }
          expect(auditedFlag, 'an audited payload was accepted with no hook').not.toBe(true);
          expect(payload['consumed']).toBe(true);
          expectConstraintsCarried(wire, received.values.tok, PACKAGE_KIND_FIELDS);
        }
      ),
      params(200)
    );
  });
});

// ---------------------------------------------------------------------------
// Pinned defects
// ---------------------------------------------------------------------------

describe('defects the properties found', () => {
  // Every defect below is fixed, and each comment describes it as it stood
  // before the fix: what the test beside it now keeps from coming back.

  // decodeGuards() finds unknown fields with for...in, which skips a
  // non-enumerable own field, while it reads a kind's field with `in`, which
  // does not. So a hidden `expiresAt` is honoured and a hidden field of a kind
  // this side lacks is dropped without a word. JSON and structured clone never
  // produce one; an in-process object (a DTO with a defineProperty, a class
  // accessor) does.
  it('refuses a non-enumerable field no kind owns (generated)', () => {
    fc.assert(
      fc.property(baseSpecArb, mutationsArb(true), (spec, mutations) => {
        const payload = mutate(buildPayload(spec), mutations);
        let value: AnyValue;
        try {
          value = SensitiveString.deserialize(payload);
        } catch {
          return;
        }
        expectConstraintsCarried(payload, value, PACKAGE_KIND_FIELDS);
      }),
      params()
    );
  });

  it('minimal: a non-enumerable unknown field', () => {
    const payload = { __sensitive: true, klass: 'credential', value: CANARY };
    Object.defineProperty(payload, 'futureGuard', { value: { maxUses: 1 }, enumerable: false });
    expect(() => SensitiveString.deserialize(payload)).toThrow(UnknownWireFieldError);
  });

  it('minimal: a class accessor for an unknown field', () => {
    class Dto {
      __sensitive = true;
      klass = 'credential';
      value = CANARY;
      get futureGuard(): unknown {
        return { maxUses: 1 };
      }
    }
    expect(() => SensitiveString.deserialize(new Dto())).toThrow(UnknownWireFieldError);
  });

  // receive() tests `container.audited === true`, so any other truthy value
  // (1, 'true', an object) reads as "not audited" and the payload is accepted
  // with no hook, where a malformed flag on a security field should refuse.
  it('refuses an audited flag that is not a boolean (generated)', () => {
    fc.assert(
      fc.property(
        baseSpecArb,
        containerArb(fc.constantFrom<unknown>(1, 'true', 'yes', {}, [], null)),
        (spec, containerMutations) => {
          fc.pre(containerMutations.some((mutation) => mutation.op === 'audited'));
          const payload = buildWorkerPayload(spec, true, [], containerMutations);
          const flag = payload['audited'];
          fc.pre(flag !== true && flag !== false && flag !== undefined);
          expect(() => fromWorkerPayload(payload)).toThrow(SensitiveStringError);
        }
      ),
      params(100)
    );
  });

  it('minimal: audited: 1 is accepted with no hook', () => {
    const payload = structuredClone(
      toWorkerPayload(
        { tok: new SensitiveString(CANARY, 'credential', 'tok') },
        { context: { name: 'sender', auditReveal: () => undefined } }
      )
    ) as unknown as Record<string, unknown>;
    payload['audited'] = 1;
    expect(() => fromWorkerPayload(payload)).toThrow(SensitiveStringError);
  });
});
