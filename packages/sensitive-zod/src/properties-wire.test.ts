/**
 * Property-based tests of `zSensitiveDeserialize()` against the wire.
 *
 * Here rather than beside the core wire properties, because this package
 * reaches core through its package name: a core test importing this source
 * would load a second copy of the class.
 *
 * The payloads and the oracle are the core suite's
 * (`sensitive-core/src/__tests__/fixtures/wire-arbitraries.ts`). The
 * invariants: `safeParse` never throws; a payload the schema accepts is one
 * `SensitiveString.deserialize()` accepts too, since the schema documents that
 * it delegates and must not be more lenient; and the value carries every
 * constraint the payload stated.
 *
 * `it.fails` pins a defect: see the note at the top of
 * sensitive-core/src/__tests__/properties-walkers.test.ts.
 */

import fc from 'fast-check';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  SensitiveString,
  setEnvironmentInfo,
  type RevealContext,
} from '@platform-sec/sensitive-string-core';
// Core's dist loads lite's dist, which the root alias does not reach; the
// package name here would load lite's source, a second copy. The relative
// path is the copy core already loaded.
import { guardsOf } from '../../sensitive-lite/dist/index.js';
import { zSensitiveDeserialize } from './index.js';
import {
  PACKAGE_KIND_FIELDS,
  WIRE_ENVIRONMENT,
  WIRE_TAGS,
  baseSpecArb,
  mutate,
  mutationsArb,
  stated,
  type BaseSpec,
} from '../../sensitive-core/src/__tests__/fixtures/wire-arbitraries.js';
import {
  changedPrototypes,
  snapshotPrototypes,
  type PrototypeSnapshot,
} from '../../sensitive-core/src/__tests__/fixtures/prototype-snapshot.js';
import { propertyParams } from '../../sensitive-core/src/__tests__/fixtures/property-params.js';
import { resetEnvironmentInfo } from '@platform-sec/sensitive-string-core/testing';

const CANARY = 'LEAKED_SECRET_abc123xyz';
const SEED = 0x5eed_0004;
const RUNS = 400;
const CTX: RevealContext = { name: 'properties-zod', tags: { ...WIRE_TAGS } };

function buildPayload(spec: BaseSpec): Record<string, unknown> {
  const value = new SensitiveString(CANARY, 'credential', spec.label, {
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.destinations !== undefined ? { destinations: spec.destinations } : {}),
    ...(spec.restrictions !== undefined ? { restrictions: spec.restrictions } : {}),
  });
  return { ...value.serialize(CTX) };
}

function accepts(payload: object): boolean {
  try {
    SensitiveString.deserialize(payload);
    return true;
  } catch {
    return false;
  }
}

let before: PrototypeSnapshot;

beforeAll(() => setEnvironmentInfo({ ...WIRE_ENVIRONMENT }));
afterAll(() => resetEnvironmentInfo());
beforeEach(() => {
  before = snapshotPrototypes();
});
afterEach(() => {
  expect(changedPrototypes(before, snapshotPrototypes())).toEqual([]);
});

const params = <T>(numRuns = RUNS): fc.Parameters<T> => propertyParams<T>(SEED, numRuns);

/**
 * The mutations the main property runs with. A `__proto__` key (set directly
 * or through JSON text) and an inherited field reach the defect pinned below,
 * so they are left out here.
 */
function withoutProtoKey(mutations: readonly { op: string; key?: string }[]): boolean {
  return !mutations.some(
    (mutation) =>
      mutation.key === '__proto__' || mutation.op === 'inherit' || mutation.op === 'jsonProto'
  );
}

describe('zSensitiveDeserialize(), generated payloads', () => {
  it('never throws from safeParse, accepts nothing core refuses, and keeps every constraint', () => {
    const schema = zSensitiveDeserialize();
    fc.assert(
      fc.property(baseSpecArb, mutationsArb(false).filter(withoutProtoKey), (spec, mutations) => {
        const payload = mutate(buildPayload(spec), mutations);
        const result = schema.safeParse(payload);
        if (!result.success) {
          expect(JSON.stringify(result.error.issues)).not.toContain(CANARY);
          return;
        }
        expect(accepts(payload), 'the schema accepted a payload core refuses').toBe(true);
        const said = stated(payload, PACKAGE_KIND_FIELDS);
        const kinds = guardsOf(result.data as unknown as Parameters<typeof guardsOf>[0]).map(
          ({ guard }) => guard.kind
        );
        if (said.expiresAt !== undefined) expect(result.data.expiresAt).toBeInstanceOf(Date);
        if (said.revoked) expect(result.data.isRevoked).toBe(true);
        if (said.destinations) expect(kinds).toContain('destination');
        if (said.restrictions) expect(kinds).toContain('environment');
      }),
      params()
    );
  });

  it('with an expected class, accepts only that class', () => {
    const schema = zSensitiveDeserialize('credential');
    fc.assert(
      fc.property(baseSpecArb, mutationsArb(false).filter(withoutProtoKey), (spec, mutations) => {
        const result = schema.safeParse(mutate(buildPayload(spec), mutations));
        if (result.success) expect(result.data.klass).toBe('credential');
      }),
      params(200)
    );
  });
});

describe('defects the properties found', () => {
  // Every defect below is fixed, and each comment describes it as it stood
  // before the fix: what the test beside it now keeps from coming back.

  // Zod's object parsing does not copy an own `__proto__` key into its
  // output, and reads only own keys for the loose catch-all, so the payload
  // that reaches deserialize() has lost the field. Core refuses the same
  // payload with UnknownWireFieldError. The schema's own comment says a key
  // it does not list must reach deserialize() so that it is refused. No kind
  // may own `__proto__`, so no constraint is lost; what is lost is the
  // refusal, and the two entry points disagree. An inherited unknown field
  // (not from JSON) is dropped the same way.
  it('accepts nothing core refuses, `__proto__` keys and inherited fields included (generated)', () => {
    const schema = zSensitiveDeserialize();
    fc.assert(
      fc.property(baseSpecArb, mutationsArb(false), (spec, mutations) => {
        const payload = mutate(buildPayload(spec), mutations);
        if (schema.safeParse(payload).success) expect(accepts(payload)).toBe(true);
      }),
      params()
    );
  });

  it('minimal: a JSON body with a "__proto__" key', () => {
    const body = JSON.parse(
      `{"__sensitive":true,"klass":"credential","value":"${CANARY}","__proto__":{"maxReveals":1}}`
    ) as object;
    expect(accepts(body)).toBe(false);
    expect(zSensitiveDeserialize().safeParse(body).success).toBe(false);
  });
});
