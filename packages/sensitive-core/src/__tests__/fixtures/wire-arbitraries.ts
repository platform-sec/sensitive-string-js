/**
 * Generators and oracles for the wire-format property suites.
 *
 * Imports nothing from the package, so a suite that loads core from source and
 * one that loads it through its package name (the Zod suite) can share it
 * without loading two copies of the class, between which no brand check passes.
 *
 * A payload is a valid `serialize()` result with mutations applied: fields
 * added, removed, retyped, moved onto a prototype, written through a JSON
 * `"__proto__"` key, or hidden as non-enumerable. The oracle reads the
 * mutated payload the way `deserialize()` documents it reads one, with `in`,
 * and reports what it states: which constraints, and which fields no kind owns.
 */

import fc from 'fast-check';

/** What one generated value is built with, before it is serialized. */
export interface BaseSpec {
  readonly label: string | undefined;
  readonly ttl: number | undefined;
  readonly destinations: readonly Record<string, string[]>[] | undefined;
  readonly restrictions: readonly Record<string, string[]>[] | undefined;
}

/** The tags under which every generated binding allows a read. */
export const WIRE_TAGS = Object.freeze({
  sink: 'wire',
  host: 'api.example.com',
  principal: 'svc-a',
});

/** The environment every generated restriction allows. */
export const WIRE_ENVIRONMENT = Object.freeze({ environment: 'test', region: 'eu-west-1' });

export const baseSpecArb: fc.Arbitrary<BaseSpec> = fc.record({
  label: fc.option(fc.string({ minLength: 1, maxLength: 8 }), { nil: undefined }),
  ttl: fc.option(fc.integer({ min: 60_000, max: 10_000_000 }), { nil: undefined }),
  destinations: fc.option(
    fc.array(
      fc
        .record(
          {
            sinks: fc.constant(['wire']),
            hosts: fc
              .subarray(['*.example.org', 'other.example.net'])
              .map((extra) => ['api.example.com', ...extra]),
            principals: fc.constant(['svc-a', 'svc-b']),
          },
          { requiredKeys: ['sinks'] }
        )
        .map((binding) => binding as Record<string, string[]>),
      { minLength: 1, maxLength: 2 }
    ),
    { nil: undefined }
  ),
  restrictions: fc.option(
    fc.array(
      fc
        .record(
          {
            allowedEnvironments: fc.constant(['test', 'staging']),
            deniedEnvironments: fc.constant(['prod']),
            allowedRegions: fc.constant(['eu-*']),
            deniedDatacenters: fc.constant(['dc-9']),
          },
          { requiredKeys: ['allowedEnvironments'] }
        )
        .map((set) => set as Record<string, string[]>),
      { minLength: 1, maxLength: 2 }
    ),
    { nil: undefined }
  ),
});

/** The fields `deserialize()` reads itself, and those of the package's kinds. */
export const CORE_FIELDS = ['__sensitive', 'value', 'klass', 'label'] as const;
export const PACKAGE_KIND_FIELDS = [
  'expiresAt',
  'revoked',
  'revocationReason',
  'destinations',
  'restrictions',
] as const;

const FUTURE = new Date(Date.now() + 3_600_000).toISOString();

/** Keys a mutation writes: every field the wire knows, names every object has, and others. */
export const mutationKeyArb = fc.oneof(
  { weight: 3, arbitrary: fc.constantFrom(...CORE_FIELDS, ...PACKAGE_KIND_FIELDS) },
  {
    weight: 2,
    arbitrary: fc.constantFrom(
      '__proto__',
      'constructor',
      'prototype',
      'toString',
      'hasOwnProperty',
      'valueOf',
      'futureGuard',
      'geoFences',
      'maxReveals',
      'allowRenewal'
    ),
  },
  { weight: 1, arbitrary: fc.string({ minLength: 1, maxLength: 6 }) }
);

/** Values a mutation writes: well-typed ones for each field, and everything else. */
export const mutationValueArb: fc.Arbitrary<unknown> = fc.oneof(
  fc.constantFrom<unknown>(
    true,
    false,
    'true',
    null,
    0,
    1,
    '',
    'credential',
    'sensitive',
    'unregistered',
    FUTURE,
    '2000-01-01T00:00:00.000Z',
    'not a date',
    [],
    [{}],
    [{ sinks: ['wire'] }],
    [{ sinks: [] }],
    [{ hosts: ['api.example.com'], extra: ['x'] }],
    [{ allowedEnvironments: ['prod'] }],
    [{ allowedEnvironments: [] }],
    [['eu']],
    { revoked: true },
    { expiresAt: FUTURE }
  ),
  fc.jsonValue({ maxDepth: 2 })
);

export type Mutation =
  | { readonly op: 'set'; readonly key: string; readonly value: unknown }
  | { readonly op: 'delete'; readonly key: string }
  | { readonly op: 'inherit'; readonly key: string; readonly value: unknown }
  | { readonly op: 'jsonProto'; readonly key: string; readonly value: unknown }
  | { readonly op: 'nullProto' }
  | { readonly op: 'hidden'; readonly key: string; readonly value: unknown };

/**
 * Mutations of a payload. `hidden` (a non-enumerable own field) reaches a
 * pinned defect, so the main properties generate without it.
 */
export function mutationsArb(withHidden: boolean): fc.Arbitrary<readonly Mutation[]> {
  const ops: fc.Arbitrary<Mutation>[] = [
    fc
      .tuple(mutationKeyArb, mutationValueArb)
      .map(([key, value]): Mutation => ({ op: 'set', key, value })),
    mutationKeyArb.map((key): Mutation => ({ op: 'delete', key })),
    fc
      .tuple(mutationKeyArb, mutationValueArb)
      .map(([key, value]): Mutation => ({ op: 'inherit', key, value })),
    fc
      .tuple(mutationKeyArb, mutationValueArb)
      .map(([key, value]): Mutation => ({ op: 'jsonProto', key, value })),
    fc.constant<Mutation>({ op: 'nullProto' }),
  ];

  if (withHidden) {
    ops.push(
      fc
        .tuple(mutationKeyArb, mutationValueArb)
        .map(([key, value]): Mutation => ({ op: 'hidden', key, value }))
    );
  }

  return fc.array(fc.oneof(...ops), { maxLength: 4 });
}

function defineOwn(target: object, key: string, value: unknown, enumerable = true): void {
  Object.defineProperty(target, key, { value, enumerable, writable: true, configurable: true });
}

/** Apply mutations to a copy of a payload. Never writes through `__proto__`. */
export function mutate(payload: object, mutations: readonly Mutation[]): object {
  let current: object = { ...payload };

  for (const mutation of mutations) {
    switch (mutation.op) {
      case 'set':
        defineOwn(current, mutation.key, mutation.value);
        break;
      case 'delete':
        delete (current as Record<string, unknown>)[mutation.key];
        break;
      case 'inherit': {
        const proto: object = {};
        defineOwn(proto, mutation.key, mutation.value);
        const next = Object.create(proto) as object;
        for (const key of Object.keys(current)) {
          defineOwn(next, key, (current as Record<string, unknown>)[key]);
        }
        current = next;
        break;
      }
      case 'jsonProto': {
        // A JSON body whose "__proto__" key carries fields: JSON.parse makes it
        // an own data property, inert on the object, which is what a body
        // parser hands over.
        const inner = JSON.stringify({ [mutation.key]: mutation.value }) ?? '{}';
        const own = JSON.stringify(current) ?? '{}';
        const text =
          own === '{}' ? `{"__proto__":${inner}}` : `${own.slice(0, -1)},"__proto__":${inner}}`;
        current = JSON.parse(text) as object;
        break;
      }
      case 'nullProto': {
        const next = Object.create(null) as object;
        for (const key of Object.keys(current)) {
          defineOwn(next, key, (current as Record<string, unknown>)[key]);
        }
        current = next;
        break;
      }
      case 'hidden':
        defineOwn(current, mutation.key, mutation.value, false);
        break;
    }
  }

  return current;
}

/** Every string-keyed field `in` finds, own or inherited, short of Object.prototype. */
export function fieldsFound(payload: object): Set<string> {
  const found = new Set<string>();

  for (
    let level: object | null = payload;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    for (const key of Object.getOwnPropertyNames(level)) found.add(key);
  }

  return found;
}

/** What a payload states, read as `deserialize()` reads it. */
export interface Stated {
  readonly expiresAt: unknown;
  readonly revoked: boolean;
  readonly destinations: boolean;
  readonly restrictions: boolean;
  /** Fields that are neither the class's own nor of a kind in `kindFields`. */
  readonly unknown: readonly string[];
}

export function stated(payload: object, kindFields: readonly string[]): Stated {
  const read = (key: string): unknown =>
    key in payload ? (payload as Record<string, unknown>)[key] : undefined;
  const known = new Set<string>([...CORE_FIELDS, ...kindFields]);

  return {
    expiresAt: read('expiresAt'),
    revoked: read('revoked') !== undefined,
    destinations: read('destinations') !== undefined,
    restrictions: read('restrictions') !== undefined,
    unknown: [...fieldsFound(payload)].filter((key) => !known.has(key)),
  };
}
