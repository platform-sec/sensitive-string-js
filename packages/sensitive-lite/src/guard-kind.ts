/**
 * Guard kinds: how a class shapes, sends and rebuilds the guards of one kind.
 *
 * A guard is one value's constraint and has no wire form of its own. A kind is
 * the part that knows what the guards of one `kind` name mean: which policy
 * fields shape them, which wire fields carry them, and how to turn those fields
 * back into specs on the other side. A class made by `createSensitive()` is
 * given the kinds it accepts, and the wire is then exactly as wide as those
 * kinds: a guard no kind answers for refuses to cross, and a field no kind owns
 * refuses to arrive.
 *
 * The facade has no kinds until the package's own features become guards, so
 * a guarded `SensitiveString` still refuses the wire, and its `deserialize()`
 * still ignores a field it does not know.
 */

import { SensitiveStringError } from './errors.js';
import {
  BUILTIN_GUARD_KINDS,
  copyList,
  guardKind,
  isGuardSpec,
  specKind,
  type Guard,
  type GuardSpec,
} from './guard.js';
import type { SensitivityClass, SensitivityPolicy } from './types.js';

/** Where an encoded guard is going: a `serialize()` result, or a worker handoff. */
export type GuardWireTarget = 'serialize' | 'handoff';

/** The wire fields one kind writes or reads, keyed by field name. */
export type WireFields = Readonly<Record<string, unknown>>;

/**
 * A policy as a bound class holds it: the core fields, and any field a kind
 * reads, which the factory refuses unless some kind claims it.
 */
export type BoundPolicy = SensitivityPolicy & { readonly [field: string]: unknown };

/**
 * One kind of guard, as a class made by `createSensitive()` understands it.
 *
 * Every hook is called with the kind object as `this`, from copies taken when
 * the class was made, so replacing a hook afterwards changes nothing. `encode()`
 * may be asked more than once for one send, the worker handoff asking before
 * any value is read, so it must have no effect beyond its answer.
 */
export interface GuardKind {
  /** The `kind` of the guards this answers for, as `defineGuard()` was given it. */
  readonly kind: string;
  /** The wire fields this kind writes and reads. No two kinds of one class share one. */
  readonly fields: readonly string[];
  /** The policy fields this kind reads. No two kinds of one class share one. */
  readonly policyFields: readonly string[];
  /**
   * The specs of this kind a new value gets, from the ones its caller passed,
   * which may be none: a default from the policy, a cap, a refusal. Run for every
   * value built from specs, a deserialized one included; never for a derivative,
   * which adopts its sources' guards as they are. Every spec it returns must be
   * of this kind.
   */
  shape(
    specs: readonly GuardSpec[],
    policy: BoundPolicy,
    klass: SensitivityClass
  ): readonly GuardSpec[];
  /**
   * The wire form of all of one value's guards of this kind at once, so the kind
   * merges them: `'drop'` sends the value without them, which is this kind's
   * explicit answer and never a default; `'refuse'` stops the send before the
   * value is read. Only fields in `fields` may be written. It may also throw an
   * error of its own, which the send then throws as it is; `label` is the
   * value's, for that error's message.
   */
  encode(
    guards: readonly Guard[],
    to: GuardWireTarget,
    label: string | undefined
  ): WireFields | 'refuse' | 'drop';
  /**
   * The specs the fields of this kind describe, called with only those of its
   * fields the payload carries, and only when it carries one. May throw to
   * refuse a malformed payload. Every spec it returns must be of this kind.
   */
  decode(wire: WireFields): readonly GuardSpec[];
}

/** A kind as a bound class holds it: validated, frozen, hooks copied. */
export interface CompiledKind {
  readonly kind: string;
  readonly fields: readonly string[];
  readonly policyFields: readonly string[];
  readonly shape: GuardKind['shape'];
  readonly encode: GuardKind['encode'];
  readonly decode: GuardKind['decode'];
  /** A package kind whose `shape()` returns the specs it is given, so it need not be asked. */
  readonly passive: boolean;
  /**
   * One of the package's kinds, which neither keeps nor writes the group its
   * `encode()` is handed, so the group is not frozen for it.
   */
  readonly builtin: boolean;
  /**
   * For a package kind, the spec of the guard every value of the class gets,
   * which the class adds at construction rather than through `shape()`, so a
   * value with no options is not shaped for it.
   */
  readonly lead: GuardSpec | undefined;
}

/**
 * The `shape()` of a package kind that adds nothing and takes nothing away.
 * A class of such kinds alone skips shaping, which a value with no guards
 * would otherwise pay for on every construction.
 *
 * @internal
 */
export const keepSpecs: GuardKind['shape'] = (specs) => specs;

/**
 * The kinds among these whose `shape()` must be asked, in the class's order.
 * Asked once per class, when it is bound, so a construction neither walks the
 * map nor asks a passive kind.
 */
export function shapingKinds(kinds: ReadonlyMap<string, CompiledKind>): readonly CompiledKind[] {
  const shaping: CompiledKind[] = [];

  for (const kind of kinds.values()) {
    if (!kind.passive) {
      shaping.push(kind);
    }
  }

  return Object.freeze(shaping);
}

/** The names in {@link CORE_WIRE_FIELDS}, as a type. */
type CoreWireField = '__sensitive' | 'value' | 'klass' | 'label';

/**
 * The same names as the keys of a record, which the compiler holds to the type
 * in both directions: one missing or one too many does not compile.
 */
const CORE_WIRE_FIELD_NAMES: Record<CoreWireField, true> = {
  __sensitive: true,
  value: true,
  klass: true,
  label: true,
};

/**
 * The fields of the wire the class writes and reads itself. Every other field
 * belongs to a kind.
 */
export const CORE_WIRE_FIELDS: readonly string[] = Object.freeze(
  Object.keys(CORE_WIRE_FIELD_NAMES)
);

/**
 * Whether `field` is one of {@link CORE_WIRE_FIELDS}, compared with each name
 * as a literal.
 *
 * `decodeGuards()` asks this of every field of every payload. Against a
 * literal the engine compares two pointers; the lookup in the class's field
 * set and the `includes()` this stands in front of cost about 15 ns a field,
 * a fifth of a plain `deserialize()` over the four. The `switch` is over the
 * type the list is made from, so a name added to one and not the other does
 * not compile.
 */
function isCoreWireField(field: string): boolean {
  const name = field as CoreWireField;

  switch (name) {
    case '__sensitive':
    case 'value':
    case 'klass':
    case 'label':
      return true;
    default: {
      const other: never = name;
      void other;
      return false;
    }
  }
}

/**
 * The fields of `SensitivityPolicy` the class reads itself. With the fields of
 * the package's kinds below, checked against the interface, so a field added
 * there without one here is a compile error rather than a policy field the
 * factory refuses as read by no kind.
 */
export const CORE_POLICY_FIELDS = Object.freeze([
  'name',
  'redact',
  'markerPattern',
  'requireConstantTimeEquals',
  'allowPartialQueries',
  'allowMask',
  'checkRevealAllowed',
  'combineClasses',
  'advisory',
] as const satisfies readonly (keyof SensitivityPolicy)[]);

/**
 * The fields of `SensitivityPolicy` the package's kinds read, which a class
 * accepts only with the kind. Each kind declares its own; this list only lets
 * the compiler see that every field of the interface is read by someone.
 */
type KindPolicyField = 'allowRenewal' | 'defaultTtl' | 'maxTtl' | 'requireExpiration';

type MissingPolicyField = Exclude<
  keyof SensitivityPolicy,
  (typeof CORE_POLICY_FIELDS)[number] | KindPolicyField
>;
const policyFieldsComplete: [MissingPolicyField] extends [never] ? true : MissingPolicyField = true;
void policyFieldsComplete;

/** The kinds of a class that was given none, and of the facade. */
export const NO_KINDS: ReadonlyMap<string, CompiledKind> = new Map();

const KIND = /^[a-z][a-z0-9-]*$/;

/**
 * The package's own kind objects, the only ones allowed a reserved name, each
 * with the spec of the guard every value of a class given it gets, if any.
 */
const builtinKinds = new WeakMap<object, GuardSpec | undefined>();

/**
 * The wire and policy fields of the package's own kinds, by the kind that owns
 * each. Reserved whether or not a class is given that kind, so a field such as
 * `destinations` always means the package's binding, on every receiver.
 */
const reservedWireFields = new Map<string, string>();
const reservedPolicyFields = new Map<string, string>();

/**
 * Mark and freeze one of the package's own kinds.
 *
 * @internal
 */
export function defineBuiltinKind(kind: GuardKind, lead?: GuardSpec): GuardKind {
  const frozen = Object.freeze({
    ...kind,
    fields: Object.freeze([...kind.fields]),
    policyFields: Object.freeze([...kind.policyFields]),
  });
  builtinKinds.set(frozen, lead);

  for (const field of frozen.fields) reservedWireFields.set(field, frozen.kind);
  for (const field of frozen.policyFields) reservedPolicyFields.set(field, frozen.kind);

  return frozen;
}

/**
 * Validate and freeze the kinds a class is given, refusing any two that would
 * claim one name, one wire field or one policy field, and any that claims a
 * field the class itself reads.
 */
export function compileKinds(kinds: unknown): ReadonlyMap<string, CompiledKind> {
  if (kinds === undefined) {
    return NO_KINDS;
  }

  if (!Array.isArray(kinds)) {
    throw new TypeError('createSensitive: kinds must be an array of guard kinds');
  }

  const compiled = new Map<string, CompiledKind>();
  const wireOwners = new Map<string, string>(CORE_WIRE_FIELDS.map((field) => [field, 'core']));
  const policyOwners = new Map<string, string>(CORE_POLICY_FIELDS.map((field) => [field, 'core']));

  for (const candidate of kinds as readonly unknown[]) {
    const kind = compileKind(candidate);

    if (compiled.has(kind.kind)) {
      throw new TypeError(`createSensitive: two kinds are named '${kind.kind}'`);
    }

    claim(wireOwners, reservedWireFields, kind.fields, kind.kind, 'wire field');
    claim(policyOwners, reservedPolicyFields, kind.policyFields, kind.kind, 'policy field');
    compiled.set(kind.kind, kind);
  }

  wireFieldSets.set(compiled, new Set(wireOwners.keys()));
  return compiled;
}

/**
 * Every wire field a class reads, its own and its kinds', per compiled kinds
 * map: what `decodeGuards()` tests each payload field against, once per field
 * rather than once per kind.
 */
const wireFieldSets = new WeakMap<ReadonlyMap<string, CompiledKind>, ReadonlySet<string>>();

function wireFieldsOf(kinds: ReadonlyMap<string, CompiledKind>): ReadonlySet<string> {
  let known = wireFieldSets.get(kinds);

  if (known === undefined) {
    known = new Set([...CORE_WIRE_FIELDS, ...[...kinds.values()].flatMap(({ fields }) => fields)]);
    wireFieldSets.set(kinds, known);
  }

  return known;
}

function compileKind(candidate: unknown): CompiledKind {
  if (typeof candidate !== 'object' || candidate === null) {
    throw new TypeError('createSensitive: every entry in kinds must be a guard kind object');
  }

  const source = candidate as Partial<Record<keyof GuardKind, unknown>>;
  const { kind, shape, encode, decode } = source;

  if (typeof kind !== 'string' || !KIND.test(kind)) {
    throw new TypeError(
      'createSensitive: a kind must be named by a lowercase slug such as "ttl", received ' +
        (typeof kind === 'string' ? JSON.stringify(kind) : typeof kind)
    );
  }

  if (BUILTIN_GUARD_KINDS.has(kind) && !builtinKinds.has(candidate)) {
    throw new TypeError(
      `createSensitive: '${kind}' is the kind of one of the package's own guards; pass the ` +
        "package's kind of that name, not one of your own"
    );
  }

  const fields = fieldList(source.fields, kind, 'fields');
  const policyFields = fieldList(source.policyFields, kind, 'policyFields');

  for (const [name, hook] of [
    ['shape', shape],
    ['encode', encode],
    ['decode', decode],
  ] as const) {
    if (typeof hook !== 'function') {
      throw new TypeError(`createSensitive: kind '${kind}' needs a ${name}() function`);
    }
  }

  const shapeHook = shape as GuardKind['shape'];
  const encodeHook = encode as GuardKind['encode'];
  const decodeHook = decode as GuardKind['decode'];

  const builtin = builtinKinds.has(candidate);

  return Object.freeze({
    kind,
    fields,
    policyFields,
    // A package kind's `shape()` and `encode()` read no `this` and are called
    // as they are, since the one runs on every construction and the other on
    // every serialization of a value with a guard, where the indirection was
    // about 6% of serializing one with a deadline; a caller's are called on
    // its own object.
    shape: builtin
      ? shapeHook
      : (specs, policy, klass) => Reflect.apply(shapeHook, candidate, [specs, policy, klass]),
    encode: builtin
      ? encodeHook
      : (guards, to, label) => Reflect.apply(encodeHook, candidate, [guards, to, label]),
    decode: (wire) => Reflect.apply(decodeHook, candidate, [wire]),
    passive: builtin && shapeHook === keepSpecs,
    builtin,
    lead: builtinKinds.get(candidate),
  } satisfies CompiledKind);
}

/**
 * The spec of the guard every value of a class with these kinds gets, placed
 * first: the revocation guard, for a class given `revocationGuardKind`. Asked once
 * per class, when it is bound.
 */
export function leadOf(kinds: ReadonlyMap<string, CompiledKind>): GuardSpec | undefined {
  for (const kind of kinds.values()) {
    if (kind.lead !== undefined) {
      return kind.lead;
    }
  }

  return undefined;
}

function fieldList(value: unknown, kind: string, name: string): readonly string[] {
  if (!Array.isArray(value) || !value.every((field) => typeof field === 'string' && field)) {
    throw new TypeError(
      `createSensitive: kind '${kind}' needs ${name} as an array of non-empty strings`
    );
  }

  const fields = value as readonly string[];

  if (new Set(fields).size !== fields.length) {
    throw new TypeError(`createSensitive: kind '${kind}' lists a field twice in ${name}`);
  }

  // A payload's field is present when `in` finds it, inherited ones included,
  // so a name every object answers to would be present in every payload; and
  // `__proto__` written to an object sets its prototype instead of a field.
  const inherited = fields.find((field) => field in Object.prototype);

  if (inherited !== undefined) {
    throw new TypeError(
      `createSensitive: kind '${kind}' lists '${inherited}' in ${name}, a name every object has`
    );
  }

  return Object.freeze([...fields]);
}

function claim(
  owners: Map<string, string>,
  reserved: ReadonlyMap<string, string>,
  fields: readonly string[],
  kind: string,
  what: string
): void {
  for (const field of fields) {
    const owner = owners.get(field);
    const builtin = reserved.get(field);

    // A kind of a reserved name is the package's own by now: compileKind
    // refused any other.
    if (builtin !== undefined && builtin !== kind) {
      throw new TypeError(
        `createSensitive: kind '${kind}' claims the ${what} '${field}', which belongs to the ` +
          `package's '${builtin}' kind`
      );
    }

    if (owner === 'core') {
      throw new TypeError(
        `createSensitive: kind '${kind}' claims the ${what} '${field}', which the class reads itself`
      );
    }

    if (owner !== undefined) {
      throw new TypeError(
        `createSensitive: kinds '${owner}' and '${kind}' both claim the ${what} '${field}'`
      );
    }

    owners.set(field, kind);
  }
}

/**
 * Refuse a policy field that neither the class nor any kind reads: a field
 * that configures nothing would otherwise be ignored without a word.
 */
export function requirePolicyFieldsClaimed(
  policy: object,
  klass: SensitivityClass,
  kinds: ReadonlyMap<string, CompiledKind>
): void {
  for (const field of Object.keys(policy)) {
    if ((CORE_POLICY_FIELDS as readonly string[]).includes(field)) {
      continue;
    }

    if (![...kinds.values()].some((kind) => kind.policyFields.includes(field))) {
      const builtin = reservedPolicyFields.get(field);

      throw new TypeError(
        `createSensitive: the policy under '${klass}' sets '${field}', which no kind reads; ` +
          'pass the guard kind that reads it in kinds' +
          (builtin === undefined
            ? ''
            : `, which is ${camel(builtin)}GuardKind from '@platform-sec/sensitive-string-lite/${builtin}'`) +
          ', or remove the field'
      );
    }
  }
}

/** No spec, returned for an empty answer without a copy. */
const NO_SPECS: readonly GuardSpec[] = Object.freeze([]);

/**
 * What a kind's `shape()` returned, checked unless the kind is one of the
 * package's, whose answer is its own specs or the list it was handed and is
 * taken as it is on every construction.
 */
function ownSpecs(kind: CompiledKind, result: unknown): readonly GuardSpec[] {
  return kind.builtin
    ? (result as readonly GuardSpec[])
    : requireOwnSpecs(result, kind.kind, 'shape');
}

/**
 * A kind's answer, checked: an array of specs of that kind and no other, so a
 * kind cannot add a guard another kind answers for.
 */
function requireOwnSpecs(result: unknown, kind: string, hook: string): readonly GuardSpec[] {
  if (!Array.isArray(result)) {
    throw new TypeError(`kind '${kind}': ${hook}() must return an array of guard specs`);
  }

  if (result.length === 0) {
    return NO_SPECS;
  }

  // Copied once and only the copy checked and used, for the reason
  // `requireSpecs()` copies a caller's list.
  const copy = copyList(result as readonly unknown[]);

  for (const spec of copy) {
    if (!isGuardSpec(spec)) {
      throw new TypeError(`kind '${kind}': ${hook}() returned an entry that is not a guard spec`);
    }

    if (specKind(spec) !== kind) {
      throw new TypeError(
        `kind '${kind}': ${hook}() returned a spec of kind '${specKind(spec)}', not its own`
      );
    }
  }

  return copy as readonly GuardSpec[];
}

/**
 * The specs a new value gets: each kind's `shape()` over the caller's specs of
 * that kind, its result in place of the first of them or at the end when there
 * were none, and every spec no kind answers for left where it was.
 */
export function shapeSpecs(
  shaping: readonly CompiledKind[],
  specs: readonly GuardSpec[],
  policy: BoundPolicy,
  klass: SensitivityClass
): readonly GuardSpec[] {
  // One kind that shapes, which is the facade's case: place its answer where
  // its first spec was, without the bookkeeping several kinds need.
  if (shaping.length === 1) {
    return shapeOne(shaping[0]!, specs, policy, klass);
  }

  // The common construction passes no guards: each kind may still add its own,
  // and nothing needs placing among a caller's.
  if (specs.length === 0) {
    let added: GuardSpec[] | undefined;

    for (const kind of shaping) {
      const own = ownSpecs(kind, kind.shape([], policy, klass));

      if (own.length !== 0) {
        (added ??= []).push(...own);
      }
    }

    return added ?? specs;
  }

  const shaped = new Map<string, readonly GuardSpec[]>();

  for (const kind of shaping) {
    const mine = specs.filter((spec) => specKind(spec) === kind.kind);
    shaped.set(kind.kind, ownSpecs(kind, kind.shape(mine, policy, klass)));
  }

  const result: GuardSpec[] = [];
  const placed = new Set<string>();

  for (const spec of specs) {
    const name = specKind(spec);
    const own = shaped.get(name);

    if (own === undefined) {
      result.push(spec);
    } else if (!placed.has(name)) {
      placed.add(name);
      result.push(...own);
    }
  }

  for (const [kind, own] of shaped) {
    if (!placed.has(kind)) {
      result.push(...own);
    }
  }

  return result;
}

/** `shapeSpecs()` for a class with one kind that shapes, with the same result. */
function shapeOne(
  kind: CompiledKind,
  specs: readonly GuardSpec[],
  policy: BoundPolicy,
  klass: SensitivityClass
): readonly GuardSpec[] {
  const mine: GuardSpec[] = [];
  let first = -1;

  for (let index = 0; index < specs.length; index++) {
    if (specKind(specs[index]!) === kind.kind) {
      if (first < 0) {
        first = index;
      }

      mine.push(specs[index]!);
    }
  }

  const own = ownSpecs(kind, kind.shape(mine, policy, klass));

  // A kind that kept the one spec of its own it was given, which is the
  // facade's ttl kind for a value with a deadline: nothing moves.
  if (own === mine && mine.length <= 1) {
    return specs;
  }

  if (first < 0) {
    return own.length === 0 ? specs : [...specs, ...own];
  }

  const result: GuardSpec[] = [];

  for (let index = 0; index < specs.length; index++) {
    const spec = specs[index]!;

    if (specKind(spec) !== kind.kind) {
      result.push(spec);
    } else if (index === first) {
      result.push(...own);
    }
  }

  return result;
}

/**
 * The wire fields of a value's guards, asked of each kind once for all of its
 * guards, or a refusal naming every kind that stopped the send. Asked before
 * the value is read, so the refusal is not a reveal.
 */
export function encodeGuards(
  kinds: ReadonlyMap<string, CompiledKind>,
  guards: readonly Guard[],
  to: GuardWireTarget,
  label: string | undefined
): WireFields | undefined {
  if (guards.length === 0) {
    return undefined;
  }

  let unknown: string[] | undefined;
  let refused: string[] | undefined;
  let fields: Record<string, unknown> | undefined;
  const { names, groups } = groupByKind(guards);

  for (let at = 0; at < names.length; at++) {
    const name = names[at]!;
    const group = groups[at]!;
    const kind = kinds.get(name);

    if (kind === undefined) {
      (unknown ??= []).push(name);
      continue;
    }

    // A caller's kind may keep its group, so it gets one it cannot change.
    // Freezing costs a plain value's serialize() about half its time, and
    // the package's own kinds read the group and drop it.
    const answer: unknown = kind.encode(kind.builtin ? group : Object.freeze(group), to, label);

    if (answer === 'drop') {
      continue;
    }

    if (answer === 'refuse') {
      (refused ??= []).push(name);
      continue;
    }

    if (typeof answer !== 'object' || answer === null || Array.isArray(answer)) {
      throw new TypeError(
        `kind '${name}': encode() must return its wire fields, 'refuse' or 'drop'`
      );
    }

    if (kind.builtin) {
      // A package kind answers with a literal it made for this call, read by
      // its keys: `Object.entries()` builds a pair per field, which was a
      // quarter of serializing a value with a deadline.
      const written = Object.keys(answer);

      for (let index = 0; index < written.length; index++) {
        const field = written[index]!;
        requireOwnField(kind, field);
        (fields ??= {})[field] = (answer as Record<string, unknown>)[field];
      }

      continue;
    }

    for (const [field, value] of Object.entries(answer)) {
      requireOwnField(kind, field);
      (fields ??= {})[field] = value;
    }
  }

  if (unknown !== undefined || refused !== undefined) {
    throw new UnserializableGuardError(
      [...(unknown ?? []), ...(refused ?? [])],
      label,
      refused ?? [],
      to
    );
  }

  return fields;
}

/** Refuse a field a kind's `encode()` wrote that is not one of its own. */
function requireOwnField(kind: CompiledKind, field: string): void {
  if (!kind.fields.includes(field)) {
    throw new TypeError(
      `kind '${kind.kind}': encode() wrote '${field}', which is not in its fields`
    );
  }
}

/** A value's guards by kind: the kinds, and beside each its guards. */
interface KindGroups {
  readonly names: readonly string[];
  readonly groups: readonly Guard[][];
}

/**
 * A value's guards by kind, in the order each kind first appears, each group a
 * fresh array a kind may keep. Two lists side by side rather than a map: a
 * value has a handful of kinds, and making and walking a `Map` cost the
 * serialization of a value with a deadline about 50 ns.
 */
function groupByKind(guards: readonly Guard[]): KindGroups {
  const first = guardKind(guards[0]!);
  let index = 1;

  while (index < guards.length && guardKind(guards[index]!) === first) {
    index++;
  }

  // Guards of one kind, which is every value of a class with only
  // `revocationGuardKind`'s lead.
  if (index === guards.length) {
    return { names: [first], groups: [guards.slice()] };
  }

  const names: string[] = [];
  const groups: Guard[][] = [];

  for (let at = 0; at < guards.length; at++) {
    const guard = guards[at]!;
    const kind = guardKind(guard);
    const known = names.indexOf(kind);

    if (known < 0) {
      names.push(kind);
      groups.push([guard]);
    } else {
      groups[known]!.push(guard);
    }
  }

  return { names, groups };
}

/**
 * Whether a for-in walk of `wire` meets every field `in` would find on it, kind
 * fields considered: its prototype is Object.prototype or null and none of its
 * own fields is hidden from the walk.
 */
function everyFieldEnumerable(wire: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(wire);

  return (
    (prototype === Object.prototype || prototype === null) &&
    Object.keys(wire).length === Object.getOwnPropertyNames(wire).length
  );
}

/**
 * The specs a payload's guard fields describe, or a refusal naming every field
 * no kind owns. Every bound class asks for the refusal, `SensitiveString`
 * included.
 */
export function decodeGuards(
  kinds: ReadonlyMap<string, CompiledKind>,
  wire: object,
  label: string | undefined,
  refuseUnknownFields: boolean
): readonly GuardSpec[] {
  // Every enumerable field, inherited ones included, because a field is read
  // below wherever `in` finds it: a payload carried by an object that inherits
  // its fields (`Object.create(wire)`, a DTO's prototype) is read as the core
  // fields are, and refused for the same unknown ones. The kinds' fields this
  // walk meets are kept, for the common payload below.
  const known = wireFieldsOf(kinds);
  let unknown: string[] | undefined;
  let listed: string[] | undefined;

  for (const field in wire) {
    // The class's own fields, which every payload has and no kind reads, are
    // told apart before the set is asked.
    if (isCoreWireField(field)) {
      continue;
    }

    if (known.has(field)) {
      (listed ??= []).push(field);
    } else if (refuseUnknownFields) {
      (unknown ??= []).push(field);
    }
  }

  // A payload that is not plain (a prototype of its own, a non-enumerable
  // field) can carry a field the for-in walk above did not meet: a
  // non-enumerable own one, or a class accessor. `in` reads a kind's field
  // there, so an unknown one there is refused too, rather than dropped.
  const walked = everyFieldEnumerable(wire);

  if (!walked && refuseUnknownFields) {
    for (
      let level: object | null = wire;
      level !== null && level !== Object.prototype;
      level = Object.getPrototypeOf(level) as object | null
    ) {
      for (const field of Object.getOwnPropertyNames(level)) {
        if (
          !isCoreWireField(field) &&
          !known.has(field) &&
          !(unknown ?? []).includes(field) &&
          !(level !== wire && field === 'constructor')
        ) {
          (unknown ??= []).push(field);
        }
      }
    }
  }

  if (unknown !== undefined) {
    throw new UnknownWireFieldError(
      unknown,
      label,
      unknown.flatMap((field) => {
        const builtin = reservedWireFields.get(field);
        return builtin === undefined ? [] : [builtin];
      })
    );
  }

  // A plain payload, every own field enumerable, has no field `in` finds that
  // the walk above did not: Object.prototype's own fields are names every
  // object has, which no kind may list. For one, the kinds read what the walk
  // listed, and a payload with no guard field costs no lookup per kind field,
  // which is the deserialization of nearly every value. Anything else (a
  // prototype of its own, a non-enumerable field) asks `in` for every field.
  if (walked && listed === undefined) {
    return NO_SPECS;
  }

  let specs: GuardSpec[] | undefined;

  for (const kind of kinds.values()) {
    // `in`, as the core fields are read: a payload whose constraints reach it
    // through its prototype must not arrive without them. Each present field
    // is read once.
    let fields: Record<string, unknown> | undefined;
    const own = kind.fields;

    for (let index = 0; index < own.length; index++) {
      const field = own[index]!;

      if (walked ? lists(listed!, field) : field in wire) {
        (fields ??= {})[field] = (wire as Record<string, unknown>)[field];
      }
    }

    if (fields === undefined) {
      continue;
    }

    // A package kind reads its fields and keeps nothing of them, and answers
    // with specs it made, so its fields are not frozen and its answer is taken
    // as it is, as `ownSpecs()` takes its `shape()`. A caller's kind gets
    // fields it cannot change, and its answer is checked.
    const made = kind.builtin
      ? kind.decode(fields)
      : requireOwnSpecs(kind.decode(Object.freeze(fields)), kind.kind, 'decode');

    for (let index = 0; index < made.length; index++) {
      (specs ??= []).push(made[index]!);
    }
  }

  return specs ?? NO_SPECS;
}

/**
 * Whether the walk listed `field`. A loop, because `includes()` is a call per
 * kind field asked, and the five the package's kinds have cost a payload with
 * a deadline about 150 ns.
 */
function lists(listed: readonly string[], field: string): boolean {
  for (let index = 0; index < listed.length; index++) {
    if (listed[index] === field) {
      return true;
    }
  }

  return false;
}

/**
 * A value whose guards cannot cross: a guard of a kind the class was not given,
 * or one whose kind refuses this send. Raised before the value is read.
 */
export class UnserializableGuardError extends SensitiveStringError {
  override readonly name = 'UnserializableGuardError';
  override readonly code = 'unserializable-guard';

  constructor(
    /** Every kind that stopped the send. */
    readonly kinds: readonly string[],
    readonly label?: string,
    /** The kinds the class was given that answered `'refuse'`; the rest it was not given. */
    readonly refused: readonly string[] = [],
    readonly to: GuardWireTarget = 'serialize'
  ) {
    const unknown = kinds.filter((kind) => !refused.includes(kind));
    const reasons: string[] = [];

    if (unknown.length !== 0) {
      reasons.push(
        `${unknown.length === 1 ? 'a guard' : 'guards'} of kind ${unknown.join(', ')}, which ` +
          'this class has no guard kind for and so no wire form. Make the class with ' +
          'createSensitive({ kinds }) given the kind, on both sides'
      );
    }

    if (refused.length !== 0) {
      reasons.push(
        `${refused.length === 1 ? 'a guard' : 'guards'} of kind ${refused.join(', ')}, whose ` +
          `kind refuses ${to === 'handoff' ? 'a worker handoff' : 'serialization'}`
      );
    }

    super(
      `Sensitive value${label !== undefined ? ` '${label}'` : ''} cannot be ` +
        `${to === 'handoff' ? 'handed off' : 'serialized'}: it carries ${reasons.join('; and ')}. ` +
        'Sending it without the guard would hand the receiver the value without the ' +
        'constraint. Do not transmit the value, or transmit one built without the guard.'
    );
  }
}

/**
 * A payload carrying a field no kind of the receiving class owns.
 *
 * Its usual cause is a rolling deploy: the sender's class has a guard kind the
 * receiver's was made without. Rebuilding without the field would accept a
 * constrained value as an unconstrained one, so it is refused.
 */
export class UnknownWireFieldError extends SensitiveStringError {
  override readonly name = 'UnknownWireFieldError';
  override readonly code = 'unknown-wire-field';

  constructor(
    readonly fields: readonly string[],
    readonly label?: string,
    /** The package's own kinds that own some of `fields`, which the receiver can import. */
    readonly packageKinds: readonly string[] = []
  ) {
    const imports = [...new Set(packageKinds)].map(
      (kind) => `${camel(kind)}GuardKind from '@platform-sec/sensitive-string-lite/${kind}'`
    );

    super(
      `Serialized sensitive value${label !== undefined ? ` '${label}'` : ''} carries ` +
        `${fields.length === 1 ? 'a field' : 'fields'} ${fields.map((f) => `'${f}'`).join(', ')} ` +
        'that no guard kind of this class owns. Either the sender has a guard kind this ' +
        'receiver was made without, which a class from createSensitive() takes in kinds' +
        (imports.length === 0 ? '' : ` (for this field, ${imports.join(' and ')})`) +
        " and SensitiveString already has for each of the package's own; or the field is " +
        'one the wire never carries, such as a reveal budget or renewal rights. Ignoring ' +
        'the field would accept the value without its constraint.'
    );
  }
}

/** `reveal-budget` to `revealBudget`, the stem of the kind's export name. */
function camel(kind: string): string {
  return kind.replace(/-([a-z0-9])/g, (_match, letter: string) => letter.toUpperCase());
}
