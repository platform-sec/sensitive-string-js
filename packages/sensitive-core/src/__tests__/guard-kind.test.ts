/**
 * Guard kinds: what a class made by `createSensitive({ kinds })` does with the
 * guards of a kind it was given, and refuses for one it was not.
 *
 * The kind under test is a region fence: a guard in the `custom` slot that
 * refuses a read whose context names no allowed region. Its kind writes every
 * fence of a value as one list of region lists, reads a `defaultRegions` policy
 * field to fence a value its caller did not, and counts its hook calls so the
 * tests can say which value was shaped and which was not.
 */

import { describe, expect, it, vi } from 'vitest';
import {
  getPolicy,
  SensitiveString,
  UnknownWireFieldError,
  UnserializableGuardError,
  type RevealContext,
} from '../index.js';
import { toWorkerPayload, UnshareableConstraintError } from '../entry/worker.js';
import { budgetGuardKind, budgetGuard } from '@platform-sec/sensitive-string-lite/budget';
import {
  createSensitive,
  defineGuard,
  guardsOf,
  type GuardKind,
  type GuardSpec,
  type GuardWireTarget,
  type WireFields,
} from '@platform-sec/sensitive-string-lite';
import { sealedStorage } from '@platform-sec/sensitive-string-lite/sealing';
import { expiresAt, ttlGuardKind } from '@platform-sec/sensitive-string-lite/ttl';
import { workerFor } from '@platform-sec/sensitive-string-lite/worker';
import { concat, substring } from '../../../sensitive-lite/src/strings.js';

const CANARY = 'LEAKED_SECRET_guard_kind_c41d07';

const regionsOf = new WeakMap<object, readonly string[]>();

class OutsideFenceError extends Error {}

function fence(...regions: string[]): GuardSpec {
  return defineGuard('custom', 'geo-fence', (handle) => {
    regionsOf.set(handle, regions);
    return {
      check(access, ctx) {
        if (access !== 'expose') return;
        const region = ctx?.tags?.['region'];
        if (typeof region !== 'string' || !regions.includes(region)) {
          throw new OutsideFenceError(`outside ${regions.join('/')}`);
        }
      },
    };
  });
}

const other = (): GuardSpec => defineGuard('custom', 'other', () => ({ check() {} }));

interface Calls {
  shape: { specs: readonly GuardSpec[]; policy: Record<string, unknown>; klass: string }[];
  encode: { count: number; to: GuardWireTarget }[];
  decode: WireFields[];
}

function geoKind(answer: (to: GuardWireTarget) => 'fields' | 'refuse' | 'drop' = () => 'fields'): {
  kind: GuardKind;
  calls: Calls;
} {
  const calls: Calls = { shape: [], encode: [], decode: [] };
  const kind: GuardKind = {
    kind: 'geo-fence',
    fields: ['geoFences'],
    policyFields: ['defaultRegions'],
    shape(specs, policy, klass) {
      calls.shape.push({ specs, policy, klass });
      const fallback = policy['defaultRegions'];
      if (specs.length === 0 && Array.isArray(fallback)) return [fence(...(fallback as string[]))];
      return specs;
    },
    encode(guards, to) {
      calls.encode.push({ count: guards.length, to });
      const decision = answer(to);
      if (decision !== 'fields') return decision;
      return { geoFences: guards.map((guard) => regionsOf.get(guard)) };
    },
    decode(wire) {
      calls.decode.push(wire);
      return (wire['geoFences'] as string[][]).map((regions) => fence(...regions));
    },
  };
  return { kind, calls };
}

const inRegion = (region: string, log?: string[]): RevealContext => ({
  name: 'test',
  tags: { region },
  ...(log === undefined
    ? {}
    : {
        auditReveal: (value: { label?: string | undefined }) => {
          log.push(value.label ?? '?');
        },
      }),
});

function caught(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected a throw');
}

describe('a factory given kinds', () => {
  it('runs the README example', () => {
    const readmeRegions = new WeakMap<object, readonly string[]>();
    const readmeFence = (...regions: string[]) =>
      defineGuard('custom', 'geo-fence', (handle) => {
        readmeRegions.set(handle, regions);
        return {
          check(access, ctx) {
            if (access === 'expose' && !regions.includes(String(ctx?.tags?.['region']))) {
              throw new Error(`Readable in ${regions.join(', ')} only`);
            }
          },
        };
      });
    const geoFence: GuardKind = {
      kind: 'geo-fence',
      fields: ['geoFences'],
      policyFields: ['defaultRegions'],
      shape: (specs, policy) =>
        specs.length === 0 && Array.isArray(policy['defaultRegions'])
          ? [readmeFence(...(policy['defaultRegions'] as string[]))]
          : specs,
      encode: (guards) => ({ geoFences: guards.map((guard) => readmeRegions.get(guard)) }),
      decode: (wire) => (wire['geoFences'] as string[][]).map((regions) => readmeFence(...regions)),
    };
    const Regional = createSensitive({
      policies: {
        credential: { name: 'credential', redact: () => '[credential]', defaultRegions: ['eu'] },
      },
      kinds: [geoFence],
    });

    const token = new Regional(CANARY, 'credential');
    const rebuilt = Regional.deserialize(token.serialize(inRegion('eu')));

    expect(() => token.reveal(inRegion('us'))).toThrow('Readable in eu only');
    expect(() => rebuilt.reveal(inRegion('us'))).toThrow('Readable in eu only');
    expect(rebuilt.reveal(inRegion('eu'))).toBe(CANARY);
    expect(String(rebuilt)).toBe('[credential]');
  });

  it.each([[['']], [[1]]])('refuses a kind whose fields include %j', (fields) => {
    const kind = { ...geoKind().kind, fields } as unknown as GuardKind;
    expect(() => createSensitive({ kinds: [kind] })).toThrow(/an array of non-empty strings/);

    const policyFields = { ...geoKind().kind, policyFields: fields } as unknown as GuardKind;
    expect(() => createSensitive({ kinds: [policyFields] })).toThrow(
      /an array of non-empty strings/
    );
  });

  describe('refuses kinds that collide', () => {
    const base = (): GuardKind => geoKind().kind;

    it('refuses two kinds with one name', () => {
      expect(() => createSensitive({ kinds: [base(), base()] })).toThrow(
        /two kinds are named 'geo-fence'/
      );
    });

    it('refuses two kinds that claim one wire field, naming both', () => {
      const second: GuardKind = { ...base(), kind: 'second', policyFields: [] };
      expect(() => createSensitive({ kinds: [base(), second] })).toThrow(
        /kinds 'geo-fence' and 'second' both claim the wire field 'geoFences'/
      );
    });

    it('refuses two kinds that claim one policy field', () => {
      const second: GuardKind = { ...base(), kind: 'second', fields: ['secondField'] };
      expect(() => createSensitive({ kinds: [base(), second] })).toThrow(
        /both claim the policy field 'defaultRegions'/
      );
    });

    it.each(['__sensitive', 'value', 'klass', 'label'])(
      'refuses a kind that claims the wire field %s',
      (field) => {
        expect(() => createSensitive({ kinds: [{ ...base(), fields: [field] }] })).toThrow(
          `claims the wire field '${field}', which the class reads itself`
        );
      }
    );

    it.each(['redact', 'allowMask', 'checkRevealAllowed'])(
      'refuses a kind that claims the policy field %s',
      (field) => {
        expect(() => createSensitive({ kinds: [{ ...base(), policyFields: [field] }] })).toThrow(
          `claims the policy field '${field}', which the class reads itself`
        );
      }
    );

    it.each([
      ['fields', 'expiresAt'],
      ['policyFields', 'maxTtl'],
    ])("refuses a kind whose %s claims the ttl kind's %s", (list, field) => {
      expect(() => createSensitive({ kinds: [{ ...base(), [list]: [field] }] })).toThrow(
        "which belongs to the package's 'ttl' kind"
      );
    });

    // A payload's field is read wherever `in` finds it, so a name every object
    // answers to would be present in every payload, and `__proto__` assigned to
    // an object sets its prototype: serialize() would drop the field silently.
    it.each([
      ['fields', '__proto__'],
      ['fields', 'constructor'],
      ['policyFields', 'toString'],
    ])('refuses a kind whose %s names %s, which every object has', (list, field) => {
      expect(() => createSensitive({ kinds: [{ ...base(), [list]: [field] }] })).toThrow(
        `lists '${field}' in ${list}, a name every object has`
      );
    });

    it('refuses a malformed kind', () => {
      expect(() => createSensitive({ kinds: 'geo' as never })).toThrow(/array of guard kinds/);
      expect(() => createSensitive({ kinds: [null as never] })).toThrow(/guard kind object/);
      expect(() => createSensitive({ kinds: [{ ...base(), kind: 'Geo' }] })).toThrow(
        /lowercase slug/
      );
      expect(() =>
        createSensitive({ kinds: [{ ...base(), fields: 'geoFences' as never }] })
      ).toThrow(/fields as an array of non-empty strings/);
      expect(() =>
        createSensitive({ kinds: [{ ...base(), fields: ['geoFences', 'geoFences'] }] })
      ).toThrow(/lists a field twice/);
      expect(() => createSensitive({ kinds: [{ ...base(), decode: undefined as never }] })).toThrow(
        /needs a decode\(\) function/
      );
    });
  });

  describe('refuses a policy field nothing reads', () => {
    it('refuses one with no kind that claims it', () => {
      expect(() =>
        createSensitive({
          policies: {
            sensitive: { name: 'sensitive', redact: () => '[x]', defaultRegions: ['eu'] },
          },
        })
      ).toThrow(/sets 'defaultRegions', which no kind reads/);
    });

    it('accepts it beside the kind that claims it, and hands it to shape()', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({
        policies: { sensitive: { name: 'sensitive', redact: () => '[x]', defaultRegions: ['eu'] } },
        kinds: [kind],
      });

      const value = new Bound(CANARY, 'sensitive');

      expect(calls.shape).toHaveLength(1);
      expect(calls.shape[0]?.policy['defaultRegions']).toEqual(['eu']);
      expect(calls.shape[0]?.klass).toBe('sensitive');
      expect(value.reveal(inRegion('eu'))).toBe(CANARY);
      expect(() => value.reveal(inRegion('us'))).toThrow(OutsideFenceError);
    });
  });

  describe('shape', () => {
    it("adds what each kind's shape() adds when the caller gave none of its kind", () => {
      // Two kinds that shape take the general path; one alone takes a
      // shortcut. A value with a spec of neither kind still gets the policy's
      // deadline and its regions, each from the kind that reads them.
      vi.useFakeTimers({ now: 0 });
      try {
        const { kind } = geoKind();
        const Bound = createSensitive({
          policies: {
            sensitive: { ...getPolicy('sensitive'), defaultTtl: 1_000, defaultRegions: ['eu'] },
          },
          kinds: [kind, ttlGuardKind],
        });

        const value = new Bound(CANARY, 'sensitive', 'v', { guards: [other()] });

        expect(expiresAt(value)?.getTime()).toBe(1_000);
        expect(guardsOf(value).map(({ guard }) => guard.kind)).toContain('geo-fence');
      } finally {
        vi.useRealTimers();
      }
    });

    it('refuses a shape() that returns something other than a guard spec', () => {
      const kind: GuardKind = { ...geoKind().kind, shape: () => [{} as GuardSpec] };
      const Bound = createSensitive({ kinds: [kind] });

      expect(() => new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] })).toThrow(
        /shape\(\) returned an entry that is not a guard spec/
      );
    });

    it("hands shape() the caller's specs of its kind and no other", () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const eu = fence('eu');

      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [other(), eu] });

      expect(calls.shape[0]?.specs).toEqual([eu]);
      expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['other', 'geo-fence']);
    });

    it("puts the shaped specs where the caller's first spec of the kind was", () => {
      const { kind } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });

      const first = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu'), other()] });
      const second = new Bound(CANARY, 'sensitive', 'v', { guards: [other(), fence('eu')] });

      expect(guardsOf(first).map(({ guard }) => guard.kind)).toEqual(['geo-fence', 'other']);
      expect(guardsOf(second).map(({ guard }) => guard.kind)).toEqual(['other', 'geo-fence']);
    });

    it('shapes fromBuffer() and fromOptional() like the constructor', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind], storage: sealedStorage });

      Bound.fromBuffer(Buffer.from(CANARY), 'sensitive', 'b', { guards: [fence('eu')] });
      Bound.fromOptional(CANARY, 'sensitive', 'o', { guards: [fence('eu')] });

      expect(calls.shape).toHaveLength(2);
    });

    it('never shapes a derivative, which shares its source guards', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      const derived = substring(value, 0, 4, inRegion('eu'));

      expect(calls.shape).toHaveLength(1);
      expect(guardsOf(derived).map(({ guard }) => guard)).toEqual(
        guardsOf(value).map(({ guard }) => guard)
      );
    });

    it('reads each entry a shape() returns once, as it checked it', () => {
      let reads = 0;
      const answer: GuardSpec[] = [];
      Object.defineProperty(answer, 0, {
        enumerable: true,
        get: () => (++reads === 1 ? fence('eu') : other()),
      });
      const Bound = createSensitive({ kinds: [{ ...geoKind().kind, shape: () => answer }] });

      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      expect(reads).toBe(1);
      expect(guardsOf(value).map(({ guard }) => guard.kind)).toEqual(['geo-fence']);
    });

    it('refuses a shape() that returns a spec of another kind, or no array', () => {
      const stray: GuardKind = { ...geoKind().kind, shape: () => [other()] };
      const scalar: GuardKind = { ...geoKind().kind, shape: () => null as never };
      // A spec's kind is the one defineGuard() gave it; one written over it is
      // not read.
      const disguised: GuardKind = {
        ...geoKind().kind,
        shape: () => [Object.defineProperty(other(), 'kind', { value: 'geo-fence' })],
      };

      expect(() => new (createSensitive({ kinds: [stray] }))(CANARY, 'sensitive')).toThrow(
        /shape\(\) returned a spec of kind 'other', not its own/
      );
      expect(() => new (createSensitive({ kinds: [disguised] }))(CANARY, 'sensitive')).toThrow(
        /shape\(\) returned a spec of kind 'other', not its own/
      );
      expect(() => new (createSensitive({ kinds: [scalar] }))(CANARY, 'sensitive')).toThrow(
        /shape\(\) must return an array/
      );
    });

    it('calls the hooks it was given, not ones swapped in afterwards', () => {
      const { kind, calls } = geoKind();
      const mutable = { ...kind };
      const Bound = createSensitive({ kinds: [mutable] });

      mutable.shape = () => {
        throw new Error('swapped in');
      };

      expect(() => new Bound(CANARY, 'sensitive')).not.toThrow();
      expect(calls.shape).toHaveLength(1);
    });
  });

  describe('serialize', () => {
    it('asks the kind once for all of a value guards of it, and writes its fields', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const a = new Bound('a', 'sensitive', 'a', { guards: [fence('eu')] });
      const b = new Bound('b', 'sensitive', 'b', { guards: [fence('eu', 'us')] });
      const joined = concat(a, b, inRegion('eu'));

      const wire = joined.serialize(inRegion('eu'));

      expect(calls.encode).toEqual([{ count: 2, to: 'serialize' }]);
      expect(wire).toEqual({
        __sensitive: true,
        klass: 'sensitive',
        value: 'ab',
        label: 'a/b',
        geoFences: [['eu'], ['eu', 'us']],
      });
    });

    it("sends the value without the guards on the kind's explicit 'drop'", () => {
      const { kind } = geoKind(() => 'drop');
      const Bound = createSensitive({ kinds: [kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      expect(value.serialize(inRegion('eu'))).toEqual({
        __sensitive: true,
        klass: 'sensitive',
        value: CANARY,
        label: 'v',
      });
    });

    it("refuses on the kind's 'refuse' before reading the value", () => {
      const log: string[] = [];
      const { kind } = geoKind(() => 'refuse');
      // The budget kind too: the reveal limit below is a guard of its own.
      const Bound = createSensitive({ kinds: [kind, budgetGuardKind] });
      const value = new Bound(CANARY, 'sensitive', 'v', {
        guards: [fence('eu'), budgetGuard({ maxReveals: 1 })],
      });

      const error = caught(() => value.serialize(inRegion('eu', log)));

      expect(error).toMatchObject({
        constructor: UnserializableGuardError,
        kinds: ['geo-fence'],
        refused: ['geo-fence'],
        to: 'serialize',
        label: 'v',
      });
      expect((error as Error).message).toMatch(/whose kind refuses serialization/);
      expect((error as Error).message).not.toContain(CANARY);
      expect(log).toEqual([]);
      expect(value.revealCount).toBe(0);
    });

    it('refuses a guard of a kind the class was not given, before reading', () => {
      const log: string[] = [];
      const { kind } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu'), other()] });

      const error = caught(() => value.serialize(inRegion('eu', log)));

      expect(error).toMatchObject({
        constructor: UnserializableGuardError,
        kinds: ['other'],
        refused: [],
      });
      expect((error as Error).message).toMatch(/no guard kind for/);
      expect(log).toEqual([]);
    });

    it('refuses an encode() that writes a field outside its own', () => {
      const leaky: GuardKind = { ...geoKind().kind, encode: () => ({ value: 'forged' }) };
      const Bound = createSensitive({ kinds: [leaky] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      expect(() => value.serialize(inRegion('eu'))).toThrow(
        /encode\(\) wrote 'value', which is not in its fields/
      );
    });

    it('refuses an encode() answer that is neither fields nor a word', () => {
      const odd: GuardKind = { ...geoKind().kind, encode: () => 'skip' as never };
      const Bound = createSensitive({ kinds: [odd] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      expect(() => value.serialize(inRegion('eu'))).toThrow(/must return its wire fields/);
    });

    it("hands a kind a frozen group of its own guards, whichever kinds the value's guards are", () => {
      const groups: (readonly unknown[])[] = [];
      const keeper = (name: string): GuardKind => ({
        ...geoKind().kind,
        kind: name,
        fields: [`${name}Field`],
        policyFields: [],
        encode: (guards) => {
          groups.push(guards);
          return 'drop';
        },
      });
      const Bound = createSensitive({ kinds: [keeper('geo-fence'), keeper('other')] });
      const alone = new Bound(CANARY, 'sensitive', 'a', { guards: [fence('eu'), fence('eu')] });
      const mixed = new Bound(CANARY, 'sensitive', 'm', { guards: [fence('eu'), other()] });

      alone.serialize(inRegion('eu'));
      mixed.serialize(inRegion('eu'));
      alone.serialize(inRegion('eu'));

      expect(groups.map((group) => group.length)).toEqual([2, 1, 1, 2]);
      expect(groups.every((group) => Object.isFrozen(group))).toBe(true);
      // A fresh array each time, never the value's own list of guards.
      expect(groups[3]).not.toBe(groups[0]);
    });
  });

  describe('deserialize', () => {
    it('rebuilds the guards through decode() and shapes them on this side', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const sent = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      const received = Bound.deserialize(sent.serialize(inRegion('eu')));

      expect(calls.decode).toEqual([{ geoFences: [['eu']] }]);
      expect(calls.shape).toHaveLength(2);
      expect(calls.shape[1]?.specs.map((spec) => spec.kind)).toEqual(['geo-fence']);
      expect(received.reveal(inRegion('eu'))).toBe(CANARY);
      expect(() => received.reveal(inRegion('us'))).toThrow(OutsideFenceError);
    });

    it('does not call decode() for a payload without its fields', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });

      Bound.deserialize({ __sensitive: true, klass: 'sensitive', value: CANARY });

      expect(calls.decode).toEqual([]);
    });

    it('refuses a field no kind owns, naming it and not the value', () => {
      const { kind } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });

      const error = caught(() =>
        Bound.deserialize({
          __sensitive: true,
          klass: 'sensitive',
          value: CANARY,
          label: 'v',
          ipAllowList: ['10.0.0.0/8'],
        })
      );

      expect(error).toMatchObject({
        constructor: UnknownWireFieldError,
        code: 'unknown-wire-field',
        fields: ['ipAllowList'],
        label: 'v',
      });
      expect((error as Error).message).toMatch(/a class from createSensitive\(\) takes in kinds/);
      expect((error as Error).message).not.toContain(CANARY);
    });

    it('refuses a guard field in a class made without its kind', () => {
      const Bound = createSensitive();
      const wire = { __sensitive: true, klass: 'sensitive', value: CANARY, geoFences: [['eu']] };

      expect(() => Bound.deserialize(wire)).toThrow(UnknownWireFieldError);
      // So does the facade, whose kinds are the package's own.
      expect(() => SensitiveString.deserialize(wire)).toThrow(UnknownWireFieldError);
    });

    it("still reads the class's own fields", () => {
      const Bound = createSensitive({ kinds: [geoKind().kind] });

      const value = Bound.deserialize({
        __sensitive: true,
        klass: 'sensitive',
        value: CANARY,
        label: 'own',
      });

      expect(value.label).toBe('own');
      expect(value.reveal(undefined)).toBe(CANARY);
    });

    it('refuses a decode() that returns a spec of another kind', () => {
      const stray: GuardKind = { ...geoKind().kind, decode: () => [other()] };
      const Bound = createSensitive({ kinds: [stray] });

      expect(() =>
        Bound.deserialize({ __sensitive: true, klass: 'sensitive', value: CANARY, geoFences: [] })
      ).toThrow(/decode\(\) returned a spec of kind 'other'/);
    });
  });

  describe('the worker handoff', () => {
    it('carries the guards and rebuilds them under the receiving class', () => {
      const { kind, calls } = geoKind();
      const Bound = createSensitive({ kinds: [kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      const payload = toWorkerPayload({ token: value }, { context: inRegion('eu') });
      const { values } = workerFor(Bound).fromWorkerPayload<{ token: typeof value }>(payload);

      expect(calls.encode.map(({ to }) => to)).toContain('handoff');
      expect(values.token.reveal(inRegion('eu'))).toBe(CANARY);
      expect(() => values.token.reveal(inRegion('us'))).toThrow(OutsideFenceError);
    });

    it('asks the kind about a handoff, not a serialization, when writing the payload', () => {
      const { kind } = geoKind((to) => (to === 'handoff' ? 'drop' : 'fields'));
      const Bound = createSensitive({ kinds: [kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      const payload = toWorkerPayload({ token: value }, { context: inRegion('eu') });

      expect(JSON.stringify(payload)).not.toContain('geoFences');
      expect(value.serialize(inRegion('eu'))).toHaveProperty('geoFences', [['eu']]);
    });

    it('refuses a kind that refuses a handoff, before reading any value', () => {
      const log: string[] = [];
      const { kind } = geoKind((to) => (to === 'handoff' ? 'refuse' : 'fields'));
      const Bound = createSensitive({ kinds: [kind] });
      const plain = new Bound('plain', 'sensitive', 'plain');
      const fenced = new Bound(CANARY, 'sensitive', 'v', { guards: [fence('eu')] });

      const error = caught(() =>
        toWorkerPayload({ plain, fenced }, { context: inRegion('eu', log) })
      );

      expect(error).toMatchObject({
        constructor: UnshareableConstraintError,
        key: 'fenced',
        constraints: ['guards'],
      });
      expect(log).toEqual([]);
      expect(fenced.serialize(inRegion('eu'))).toHaveProperty('geoFences');
    });

    it('refuses a guard of a kind the class was not given', () => {
      const Bound = createSensitive({ kinds: [geoKind().kind] });
      const value = new Bound(CANARY, 'sensitive', 'v', { guards: [other()] });

      expect(() => toWorkerPayload({ token: value })).toThrow(UnshareableConstraintError);
    });
  });
});
