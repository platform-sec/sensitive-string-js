import {
  readExposed,
  resolveBinding,
  Sensitive,
  type BoundClass,
  isSensitiveValue,
} from './sensitive-string.js';
import type {
  ClassOptions,
  SensitivityClass,
  RevealContext,
  SensitiveStringOptions,
} from './types.js';
import { assignOwn } from './own-property.js';
import { compileClassification } from './classification.js';
import type { ClassificationSpec, CompiledClassification, FieldClass } from './classification.js';
import { registerLibraryFile } from './library-files.js';

// These run between the caller and the class, so a stack development mode
// captures drops their frames along with the class's.
registerLibraryFile();

/**
 * Class, optional audit label, and optional lifetime for one configured field path.
 *
 * @typeParam O - The construction options of the class that wraps it:
 *   `SensitiveString`'s by default, {@link ClassOptions} for a class that
 *   reads only `guards` and `sealed`, as {@link wrapFor} infers.
 */
export interface SensitiveFieldOptions<O extends object = SensitiveStringOptions> {
  klass: SensitivityClass;
  label?: string;
  /**
   * Construction options for the wrapped value, most usefully a deadline.
   *
   * A secrets manager that reports when a secret expires has to bind that
   * deadline to every field it wrapped, and a wrapper that could only carry a
   * class and a label would leave the deadline in provider metadata that
   * nothing enforces.
   */
  options?: O;
}

/**
 * Configuration for path-based sensitive field wrapping.
 * Keys are dot-notation paths. Values are either sensitivity classes or an
 * object containing a class and optional label.
 *
 * @example
 * ```ts
 * const config: SensitiveFieldConfig = {
 *   'user.email': 'sensitive',
 *   'user.ssn': { klass: 'sensitive', label: 'ssn' },
 *   'session.refresh': { klass: 'credential', options: { ttl: 60_000 } },
 *   'credentials.apiKey': 'credential',
 *   'session.token': 'credential',
 * };
 * ```
 */
export type SensitiveFieldConfig<O extends object = SensitiveStringOptions> = Record<
  string,
  SensitivityClass | SensitiveFieldOptions<O>
>;

/**
 * Result type after wrapping - transforms string fields at specified paths
 * to SensitiveString instances while preserving the rest of the structure.
 *
 * Note: Due to TypeScript limitations with dynamic path-based transformations,
 * the exact return type is complex. In practice, the wrapped object maintains
 * the same shape but with specified string fields converted to SensitiveString.
 */
export type WrappedResult<T> = T extends object ? { [K in keyof T]: WrappedResult<T[K]> } : T;

/**
 * Get a value from an object by dot-notation path.
 *
 * @param obj - The object to traverse
 * @param path - Dot-notation path (e.g., 'user.email' or 'additionalData.cardBin')
 * @returns The value at the path, or undefined if not found
 */
/**
 * Build one wrapped leaf under the bound class: the base constructor alone, so a
 * subclass constructor never runs for a value the package builds.
 */
function build(
  cls: BoundClass,
  value: string,
  klass: SensitivityClass,
  label: string | undefined,
  options: object | undefined
): Sensitive<SensitivityClass> {
  return Reflect.construct(
    Sensitive,
    [value, klass, label, options],
    cls
  ) as Sensitive<SensitivityClass>;
}

/** The names a dot path must not follow through the prototype chain. */
function isReservedName(part: string): boolean {
  return part === '__proto__' || part === 'constructor' || part === 'prototype';
}

/**
 * The values a path reaches when an array stands before its last name and the
 * path names a field of the array's elements, as `cards.pan` does in
 * `{ cards: [{ pan }] }`. Neither wrap follows such a path, so a config that
 * declares one reads as protecting the field and protects nothing; the two
 * report functions follow it, so they can say so. Empty when the path crosses
 * no array that way.
 */
function valuesAcrossArrays(
  obj: unknown,
  parts: readonly string[],
  from = 0,
  found: unknown[] = []
): unknown[] {
  let current = obj;

  for (let index = from; index < parts.length; index++) {
    if (current === null || typeof current !== 'object') {
      return found;
    }

    const part = parts[index] as string;

    if (Array.isArray(current) && !Object.hasOwn(current, part)) {
      for (const element of current as unknown[]) {
        valuesAcrossArrays(element, parts, index, found);
      }
      return found;
    }

    current = isReservedName(part)
      ? Object.hasOwn(current, part)
        ? Object.getOwnPropertyDescriptor(current, part)?.value
        : undefined
      : (current as Record<string, unknown>)[part];
  }

  if (from !== 0 && current !== undefined && current !== null) {
    found.push(current);
  }

  return found;
}

function getByPath(obj: unknown, path: string): unknown {
  return getByParts(obj, path.split('.'));
}

/**
 * `getByPath` over a path split already. The wrap and the unwrap read a path
 * and then write it, and splitting it for each was about 5% of what a payload
 * cost; they split once and pass the parts to both.
 */
function getByParts(obj: unknown, parts: readonly string[]): unknown {
  let current: unknown = obj;

  for (const part of parts) {
    if (current === null || current === undefined) {
      return undefined;
    }
    if (typeof current !== 'object') {
      return undefined;
    }
    // These three names are routes into the prototype chain when they are not
    // an own property, so they are followed only as an own data property,
    // which is what a parsed body's key named one of them is.
    if (isReservedName(part)) {
      current = Object.hasOwn(current, part)
        ? Object.getOwnPropertyDescriptor(current, part)?.value
        : undefined;
      continue;
    }
    current = (current as Record<string, unknown>)[part];
  }

  return current;
}

/**
 * Set a value in an object by dot-notation path.
 * Creates intermediate objects if they don't exist.
 *
 * @param obj - The object to modify (mutates in place)
 * @param parts - The path, split at its dots
 * @param value - The value to set
 */
function setByParts(obj: Record<string, unknown>, parts: readonly string[], value: unknown): void {
  let current: Record<string, unknown> = obj;

  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i];
    if (part === undefined) continue;
    if (isReservedName(part)) {
      const next: unknown = Object.hasOwn(current, part)
        ? Object.getOwnPropertyDescriptor(current, part)?.value
        : undefined;
      if (next === null || typeof next !== 'object') {
        return;
      }
      current = next as Record<string, unknown>;
      continue;
    }
    if (!(part in current) || typeof current[part] !== 'object' || current[part] === null) {
      current[part] = {};
    }
    current = current[part] as Record<string, unknown>;
  }

  const lastPart = parts[parts.length - 1];
  if (lastPart !== undefined) {
    if (isReservedName(lastPart)) {
      if (Object.hasOwn(current, lastPart)) {
        assignOwn(current, lastPart, value);
      }
      return;
    }
    current[lastPart] = value;
  }
}

/**
 * Refuse a protected value handed in as the whole object to wrap.
 *
 * `deepClone` returns an instance by reference, and a walk over it would see
 * its own public `klass` and `label` and write wrapped values over them in
 * place, on the caller's object, leaving an instance that cannot render or
 * reveal. A value that is already protected has nothing here to do.
 */
function refuseInstanceRoot(obj: unknown, where: string): void {
  if (isSensitiveValue(obj, where)) {
    throw new TypeError(
      `${where}: expected a parsed object, received a SensitiveString. The value is already ` +
        'protected; wrap the object that holds it.'
    );
  }
}

/**
 * Refuse a list of paths where the config object belongs.
 *
 * `['token']` reads as "wrap token", and its keys are `'0'`, so the walk found
 * no path and returned the clone with every field still a plain string. That
 * is under-protection that fails silently, in code TypeScript does not check.
 */
function refuseListConfig(config: unknown, where: string): void {
  if (Array.isArray(config)) {
    throw new TypeError(
      `${where}: the config is an object mapping each path to its class, such as ` +
        "{ 'auth.token': 'credential' }, not a list of paths."
    );
  }
}

/** How much of an unknown key's name a refusal quotes. */
const MAX_KEY_NAME = 64;

/** What a path's entry and the classification wrap's options are read for. */
const FIELD_KEYS: readonly string[] = ['klass', 'label', 'options'];
const CLASSIFIED_KEYS: readonly string[] = ['label', 'options'];
const SPEC_KEYS: readonly string[] = ['fields', 'rules', 'fallback'];

/**
 * Refuse a key the wrap does not read, naming it, as the constructors refuse an
 * option no class reads. `{ klass, ttl }` for `{ klass, options: { ttl } }`, or
 * `{ ttl }` handed to `wrapSensitiveByClassification` for `{ options: { ttl } }`,
 * wrapped every value with no deadline. Every string key below
 * `Object.prototype` is checked, as `ownOptions()` takes them, but
 * `constructor` and a key set to `undefined`.
 */
function refuseUnknownKeys(given: unknown, known: readonly string[], where: string): void {
  if (given === undefined) {
    return;
  }

  if (given === null || typeof given !== 'object' || Array.isArray(given)) {
    throw new TypeError(`${where} must be an object or undefined`);
  }

  for (
    let level: object | null = given;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    for (const name of Reflect.ownKeys(level)) {
      if (typeof name !== 'string' || name === 'constructor' || known.includes(name)) {
        continue;
      }

      if (Reflect.get(given, name) === undefined) {
        continue;
      }

      const shown = name.length > MAX_KEY_NAME ? `${name.slice(0, MAX_KEY_NAME)}...` : name;

      throw new TypeError(
        `${where}: ${JSON.stringify(shown)} is not a key it reads; it reads ${known.join(', ')}. ` +
          'A key nobody reads is a constraint the wrapped values would not have'
      );
    }
  }
}

/** {@link refuseUnknownKeys} for each object entry of a path config. */
function refuseUnknownEntryKeys(
  entries: readonly [string, SensitiveFieldConfig<object>[string]][],
  where: string
): void {
  for (const [path, fieldConfig] of entries) {
    if (typeof fieldConfig !== 'string') {
      refuseUnknownKeys(fieldConfig, FIELD_KEYS, `${where}: the entry for '${path}'`);
    }
  }
}

/**
 * Deep clone an object, preserving most types.
 * Does not clone functions, symbols, or class instances (except Date).
 *
 * A key named `__proto__` is copied as the own data property it was, never
 * assigned: see `assignOwn`. A webhook body is the input this function was
 * written for, and an attacker chooses its keys.
 */
function deepClone<T>(obj: T, where: string, maxDepth = Infinity, depth = 1): T {
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }

  if (obj instanceof Date) {
    return new Date(obj.getTime()) as unknown as T;
  }

  if (isSensitiveValue(obj, where)) {
    return obj; // Don't clone SensitiveString instances
  }

  // A container, as the walk counts one.
  if (depth > maxDepth) {
    refuseDeep(where);
  }

  if (Array.isArray(obj)) {
    return obj.map((item: unknown) => deepClone(item, where, maxDepth, depth + 1)) as T;
  }

  const cloned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    assignOwn(cloned, key, deepClone(value, where, maxDepth, depth + 1));
  }

  return cloned as T;
}

function wrapByPath<T extends object>(
  cls: BoundClass,
  obj: T,
  config: SensitiveFieldConfig<object>
): T {
  refuseInstanceRoot(obj, 'wrapSensitiveByPath');
  refuseListConfig(config, 'wrapSensitiveByPath');

  // Read once, so a getter on the config cannot show the check one entry and
  // the wrap another, and checked whole before anything is wrapped.
  const entries = Object.entries(config);
  refuseUnknownEntryKeys(entries, 'wrapSensitiveByPath');

  // Deep clone to avoid mutating the original
  const result = deepClone(obj, 'wrapSensitiveByPath') as Record<string, unknown>;

  // An array path is applied after every string path, and a deeper array path
  // before a shallower one. Two declarations overlap only through an array,
  // `keys` and `keys.1`, and in key order the array's would wrap the element
  // first and the element's own class would find an instance and be skipped:
  // a field declared credential would arrive as sensitive. The more specific
  // declaration wins instead, whatever order the config lists them in.
  let lists:
    | {
        readonly list: unknown[];
        readonly depth: number;
        readonly resolved: SensitiveFieldOptions<object>;
      }[]
    | undefined;

  for (const [path, fieldConfig] of entries) {
    const parts = path.split('.');
    const value = getByParts(result, parts);

    const resolved: SensitiveFieldOptions<object> =
      typeof fieldConfig === 'string' ? { klass: fieldConfig } : fieldConfig;

    if (typeof value === 'string') {
      const wrapped = build(cls, value, resolved.klass, resolved.label, resolved.options);
      setByParts(result, parts, wrapped);
    } else if (Array.isArray(value)) {
      (lists ??= []).push({ list: value, depth: parts.length, resolved });
    }
    // If already a SensitiveString, leave it alone
    // If undefined/null/other type, skip
  }

  if (lists !== undefined) {
    if (lists.length > 1) {
      lists.sort((a, b) => b.depth - a.depth);
    }

    // The clone's own arrays, so wrapping in place mutates nothing the caller
    // holds. Each element gets the class, the label and the options the path
    // declared: one declaration is one classification, however many values
    // stand at it.
    for (const { list, resolved } of lists) {
      wrapElements(cls, list, resolved);
    }
  }

  return result as T;
}

/**
 * Wrap every string element of an array a declared path holds, through nested
 * arrays. Anything else, an object or a number, stays as it is, for the reason
 * the leaf walk leaves them: a path names values of one class, and an object
 * inside the list is addressed by a deeper path or left alone.
 */
function wrapElements(
  cls: BoundClass,
  list: unknown[],
  resolved: SensitiveFieldOptions<object>
): void {
  list.forEach((item, index) => {
    if (typeof item === 'string') {
      list[index] = build(cls, item, resolved.klass, resolved.label, resolved.options);
    } else if (Array.isArray(item)) {
      wrapElements(cls, item, resolved);
    }
  });
}

/** The reverse, for `unwrapSensitiveByPath`: every instance in the list is revealed. */
function unwrapElements(list: unknown[], ctx: RevealContext | undefined): void {
  list.forEach((item, index) => {
    if (isSensitiveValue(item, 'unwrapSensitiveByPath')) {
      list[index] = readExposed(item, ctx);
    } else if (Array.isArray(item)) {
      unwrapElements(item, ctx);
    }
  });
}

/**
 * Whether `wrapSensitiveByPath` would act on everything in this array: each
 * element is a string, an instance, or such an array. An empty array passes,
 * since nothing in it is left unprotected.
 */
function isWrappableArray(list: unknown[]): boolean {
  return list.every(
    (item) =>
      typeof item === 'string' ||
      isSensitiveValue(item, 'validateSensitiveFieldConfig') ||
      (Array.isArray(item) && isWrappableArray(item))
  );
}

/**
 * Whether every element of this array is an instance, through nested arrays.
 * A plain string is unwrapped, and so is anything else that is not an
 * instance, on the rule `checkSensitiveFieldsWrapped` applies at the path.
 */
/** Whether a value the check reached is wrapped: an instance, or an array of them. */
function isWrappedLeaf(value: unknown): boolean {
  return (
    isSensitiveValue(value, 'checkSensitiveFieldsWrapped') ||
    (Array.isArray(value) && isWrappedArray(value))
  );
}

function isWrappedArray(list: unknown[]): boolean {
  return list.every(
    (item) =>
      isSensitiveValue(item, 'checkSensitiveFieldsWrapped') ||
      (Array.isArray(item) && isWrappedArray(item))
  );
}

/**
 * How `wrapSensitiveByClassification` labels and constructs what it wraps.
 *
 * @typeParam O - The construction options of the class that wraps, as for
 *   {@link SensitiveFieldOptions}.
 */
export interface ClassifiedWrapOptions<O extends object = SensitiveStringOptions> {
  /**
   * The audit label for every wrapped leaf: a fixed string, or a function of
   * the leaf's dot path and its nearest key that returns one, or `undefined`
   * for no label. Paths and keys are field names, never values.
   */
  label?: string | ((path: string, key: string) => string | undefined);
  /** Construction options for every wrapped leaf, most usefully a deadline or a destination. */
  options?: O;
}

/**
 * The classification a leaf gets under a spec.
 *
 * The authoritative name is the dot path with array indices, so a spec can
 * name one element. The aliases are the same path with its trailing indices
 * stripped, so `fields: { 'db.replicaUrls': 'credential' }` classifies every
 * element of that array, and the nearest key name, so a rule written as
 * `/password/` matches `db.password` without the caller anticipating the
 * nesting. The secrets layer classifies with the same three names.
 */
function classifyLeaf(
  spec: CompiledClassification,
  path: string,
  keyPath: string,
  key: string
): FieldClass | undefined {
  return spec.classify(path, path === keyPath ? [key] : [keyPath, key]);
}

/** A container the classification walk descends into: a plain object or an array. */
function isContainer(value: unknown): value is Record<string, unknown> | unknown[] {
  return (
    value !== null &&
    typeof value === 'object' &&
    !isSensitiveValue(value, 'a classification walk') &&
    !(value instanceof Date)
  );
}

/**
 * The deepest a payload walked by classification may nest. A payload nested
 * deeper is refused rather than walked in part, since a leaf left unwalked is
 * a leaf left unwrapped. The cost itself is bounded by
 * {@link MAX_CLASSIFIED_PATH_LENGTH}, which this cap alone does not do: long
 * keys make a long path at any depth.
 */
export const MAX_CLASSIFIED_DEPTH = 64;

/**
 * The longest dot path, indices included, under which classification will
 * classify a leaf. Each leaf is classified against its whole path, so a walk
 * costs the number of leaves times the path's length: a 478 KB body whose
 * 20000 leaves sat 60 levels below keys of 4000 characters took 6.1 s, a
 * request body that costs the square of its size.
 *
 * A rule's own cost is the rule author's, and it is paid once per leaf: a
 * rule with an unbounded quantifier between literals, `/secret.*key/i`,
 * scans in the square of the path's length a path that repeats the first
 * literal. Measured with 100 000 leaves under one such key, a 1.26 MB body
 * took 17 to 19 s at a cap of 1024 and about 1 s at this one, where a plain
 * key costs 0.2 s. Anchor a rule, or match a literal, to keep it linear.
 */
export const MAX_CLASSIFIED_PATH_LENGTH = 256;

function refuseDeep(where: string): never {
  throw new TypeError(
    `${where}: the payload nests more than ${MAX_CLASSIFIED_DEPTH} levels deep; ` +
      'flatten it or wrap it by path'
  );
}

function refuseLongPath(where: string, path: string): void {
  if (path.length > MAX_CLASSIFIED_PATH_LENGTH) {
    throw new TypeError(
      `${where}: a leaf's dot path is ${path.length} characters, and classification takes ` +
        `at most ${MAX_CLASSIFIED_PATH_LENGTH}, since each leaf is classified against its ` +
        'whole path; shorten the keys or wrap it by path'
    );
  }
}

/**
 * Visit every string leaf of a JSON-shaped object with its classification.
 *
 * `path` carries array indices and `keyPath` does not, so a leaf inside an
 * array is classified under the array's own name as well as its own. `key` is
 * the nearest object key, which an index never replaces.
 *
 * A leaf that is not a string is passed over before it is classified. Neither
 * caller acts on one, and in a payload already wrapped every protected leaf is
 * an instance: classifying those, a map lookup and a pattern test per name,
 * was three quarters of what `checkClassifiedFieldsWrapped()` cost to answer
 * that nothing was left to wrap.
 *
 * @throws TypeError Past {@link MAX_CLASSIFIED_DEPTH} levels, or at a string
 *   leaf whose dot path is longer than {@link MAX_CLASSIFIED_PATH_LENGTH},
 *   naming `where`.
 */
function walkLeaves(
  where: string,
  depth: number,
  node: Record<string, unknown> | unknown[],
  spec: CompiledClassification,
  path: string,
  keyPath: string,
  key: string,
  visit: (
    container: Record<string, unknown> | unknown[],
    entry: string,
    value: string,
    klass: FieldClass | undefined,
    path: string,
    key: string
  ) => void
): void {
  if (depth > MAX_CLASSIFIED_DEPTH) {
    refuseDeep(where);
  }

  if (Array.isArray(node)) {
    node.forEach((value, index) => {
      const childPath = path === '' ? String(index) : `${path}.${index}`;

      if (isContainer(value)) {
        walkLeaves(where, depth + 1, value, spec, childPath, keyPath, key, visit);
        return;
      }

      if (typeof value !== 'string') {
        return;
      }

      refuseLongPath(where, childPath);
      visit(
        node,
        String(index),
        value,
        classifyLeaf(spec, childPath, keyPath, key),
        childPath,
        key
      );
    });
    return;
  }

  for (const [entry, value] of Object.entries(node)) {
    // `constructor`, `prototype` and an own `__proto__` are visited like any
    // other key. The path helpers refuse to traverse those names because a
    // dot path is a route into the object, and the route is the hazard; here
    // the key is data the payload chose, `constructor` is a legal header
    // name, and a string under it is exactly what a fallback means to wrap
    // and a check means to report. The write goes through `assignOwn`, so an
    // own `__proto__` stays the inert data property the clone gave it.
    const childPath = path === '' ? entry : `${path}.${entry}`;
    const childKeyPath = keyPath === '' ? entry : `${keyPath}.${entry}`;

    if (isContainer(value)) {
      walkLeaves(where, depth + 1, value, spec, childPath, childKeyPath, entry, visit);
      continue;
    }

    if (typeof value !== 'string') {
      continue;
    }

    refuseLongPath(where, childPath);
    visit(node, entry, value, classifyLeaf(spec, childPath, childKeyPath, entry), childPath, entry);
  }
}

function wrapByClassification<T extends object>(
  cls: BoundClass,
  obj: T,
  spec: ClassificationSpec,
  options: ClassifiedWrapOptions<object>
): T {
  if (obj === null || typeof obj !== 'object') {
    throw new TypeError(
      `wrapSensitiveByClassification: expected a parsed object, received ${obj === null ? 'null' : typeof obj}`
    );
  }

  refuseInstanceRoot(obj, 'wrapSensitiveByClassification');
  refuseUnknownKeys(options, CLASSIFIED_KEYS, 'wrapSensitiveByClassification: the options');

  const compiled = compileClassification(spec);
  // The spec at the call site rather than in `compileClassification`, which
  // other packages compile their own specs through: `{ fallback, options }`
  // passed as the spec wrapped every value with no deadline and no label.
  refuseUnknownKeys(spec, SPEC_KEYS, 'wrapSensitiveByClassification: the spec');
  // The clone is bounded too, so a payload nested thousands deep is refused
  // with the walk's TypeError rather than overflowing the stack first.
  const result = deepClone(obj, 'wrapSensitiveByClassification', MAX_CLASSIFIED_DEPTH) as
    Record<string, unknown> | unknown[];
  const { label, options: construction } = options;

  walkLeaves(
    'wrapSensitiveByClassification',
    1,
    result,
    compiled,
    '',
    '',
    '',
    (container, entry, value, klass, path, key) => {
      if (klass === undefined || klass === 'plain') {
        return;
      }

      const resolvedLabel = typeof label === 'function' ? label(path, key) : label;
      const wrapped = build(cls, value, klass, resolvedLabel, construction);

      if (Array.isArray(container)) {
        container[Number(entry)] = wrapped;
      } else {
        assignOwn(container, entry, wrapped);
      }
    }
  );

  return result as T;
}

/**
 * Report every string leaf a classification spec says is sensitive and that
 * is still a plain string.
 *
 * The inverse of `checkSensitiveFieldsWrapped`: that one walks the config and
 * asks the object, so a key the object carries and the config does not name
 * is invisible to it, which is exactly the key an untrusted payload adds.
 * This one walks the object and asks the spec, so the key it reports is the
 * one nobody declared.
 *
 * Used the way the path helper's checks are used: in a test over a sample
 * payload, or as a guard at a boundary before the object is logged or sent.
 * Non-string leaves are not reported, since the wrapper would not have
 * wrapped them.
 *
 * @param obj - The object to check
 * @param spec - The classification the object should satisfy
 * @returns `allWrapped`, and the dot paths of the string leaves that are not
 *   wrapped
 * @throws TypeError Past {@link MAX_CLASSIFIED_DEPTH} levels or
 *   {@link MAX_CLASSIFIED_PATH_LENGTH} characters of dot path, as the wrap
 *   does.
 *
 * @example
 * ```ts
 * const check = checkClassifiedFieldsWrapped(payload, { fallback: 'credential' });
 * if (!check.allWrapped) {
 *   throw new Error(`Unwrapped sensitive fields: ${check.unwrappedPaths.join(', ')}`);
 * }
 * ```
 */
export function checkClassifiedFieldsWrapped(
  obj: unknown,
  spec: ClassificationSpec
): { allWrapped: boolean; unwrappedPaths: string[] } {
  const unwrappedPaths: string[] = [];
  const compiled = compileClassification(spec);
  refuseUnknownKeys(spec, SPEC_KEYS, 'checkClassifiedFieldsWrapped: the spec');

  if (isContainer(obj)) {
    walkLeaves(
      'checkClassifiedFieldsWrapped',
      1,
      obj,
      compiled,
      '',
      '',
      '',
      (_container, _entry, _value, klass, path) => {
        if (klass !== undefined && klass !== 'plain') {
          unwrappedPaths.push(path);
        }
      }
    );
  }

  return {
    allWrapped: unwrappedPaths.length === 0,
    unwrappedPaths,
  };
}

/**
 * `unwrapSensitiveByPath()` with the context required: pass `undefined` to
 * state that there is none. Each instance is read through the base's gate under
 * exactly this context, a `SensitiveString` included, whose own `reveal()` would
 * fill a missing one from the ambient context. The root's `unwrapSensitiveByPath` is this with a
 * missing context filled from the ambient one, and documents what both do.
 *
 * Not exported from the package root, which has the facade's function under
 * this name; lite's `/wrap` entry point exports it.
 */
export function unwrapSensitiveByPath<T extends object>(
  obj: T,
  config: SensitiveFieldConfig<object>,
  ctx: RevealContext | undefined
): T {
  refuseListConfig(config, 'unwrapSensitiveByPath');

  // Deep clone to avoid mutating the original
  const result = deepClone(obj, 'unwrapSensitiveByPath') as Record<string, unknown>;

  for (const path of Object.keys(config)) {
    const parts = path.split('.');
    const value = getByParts(result, parts);

    if (isSensitiveValue(value, 'unwrapSensitiveByPath')) {
      const raw = readExposed(value, ctx);
      setByParts(result, parts, raw);
    } else if (Array.isArray(value)) {
      // The wrap side's counterpart: every instance in the clone's array is
      // revealed under the same context, and a plain element stays as it is.
      unwrapElements(value, ctx);
    }
    // If already a plain string or other type, leave it alone
  }

  return result as T;
}

/**
 * Validate that all paths in a config exist in a sample object.
 * Useful for catching typos in path configurations during testing.
 *
 * `missingPaths` holds a declared path that is not in the object at all, which
 * is usually a typo. `unwrappablePaths` holds one that is there and holds
 * something `wrapSensitiveByPath` will not act on: an object, a number, `null`,
 * or an array with any of those in it. That case used to pass silently and is
 * the one worth failing a test over, since the config reads as though the field
 * is protected and nothing protects it. An array of strings is not such a case
 * since 2026-09-19: the helper wraps every element of it.
 *
 * @param sampleObj - A sample object to validate against
 * @param config - The sensitive field configuration to validate
 * @returns `valid`, plus `missingPaths` and `unwrappablePaths`
 *
 * @example
 * ```ts
 * // In your test file
 * const validation = validateSensitiveFieldConfig(samplePSPWebhook, PSP_SENSITIVE_FIELDS);
 * expect(validation.valid).toBe(true);
 * expect(validation.missingPaths).toEqual([]);
 * expect(validation.unwrappablePaths).toEqual([]);
 * ```
 */
export function validateSensitiveFieldConfig(
  sampleObj: unknown,
  config: SensitiveFieldConfig<object>
): { valid: boolean; missingPaths: string[]; unwrappablePaths: string[] } {
  const missingPaths: string[] = [];
  const unwrappablePaths: string[] = [];

  // A typo is what this function is for, and a key the wrap would refuse is
  // one: reported the way the wrap reports it.
  refuseUnknownEntryKeys(Object.entries(config), 'validateSensitiveFieldConfig');

  for (const path of Object.keys(config)) {
    const value = getByPath(sampleObj, path);
    if (value === undefined || value === null) {
      // A path through an array of objects is there, and is one the wrap does
      // not follow, which is the unwrappable case rather than a typo.
      if (valuesAcrossArrays(sampleObj, path.split('.')).length !== 0) {
        unwrappablePaths.push(path);
      } else {
        missingPaths.push(path);
      }
      continue;
    }
    // Declared, present, and something `wrapSensitiveByPath` will not act on
    // in full. Reported separately from a missing path: the path is right and
    // the value is the wrong shape, which is a different mistake and has a
    // different fix. An array is the wrong shape only when something in it is.
    if (
      typeof value !== 'string' &&
      !isSensitiveValue(value, 'validateSensitiveFieldConfig') &&
      !(Array.isArray(value) && isWrappableArray(value))
    ) {
      unwrappablePaths.push(path);
    }
  }

  return {
    valid: missingPaths.length === 0 && unwrappablePaths.length === 0,
    missingPaths,
    unwrappablePaths,
  };
}

/**
 * Check if an object contains any unwrapped sensitive fields
 * based on the provided configuration.
 *
 * Useful for validation to ensure all sensitive fields have been wrapped.
 *
 * @param obj - The object to check
 * @param config - The sensitive field configuration
 * @returns An object with `allWrapped` boolean and `unwrappedPaths` array
 *
 * @example
 * ```ts
 * const check = checkSensitiveFieldsWrapped(webhook, PSP_SENSITIVE_FIELDS);
 * if (!check.allWrapped) {
 *   throw new Error(`Unwrapped sensitive fields: ${check.unwrappedPaths.join(', ')}`);
 * }
 * ```
 */
export function checkSensitiveFieldsWrapped(
  obj: unknown,
  config: SensitiveFieldConfig<object>
): { allWrapped: boolean; unwrappedPaths: string[] } {
  const unwrappedPaths: string[] = [];

  for (const path of Object.keys(config)) {
    const value = getByPath(obj, path);

    // Absent is not unwrapped. An optional field that is not there carries no
    // secret, and `validateSensitiveFieldConfig` is what reports a path that
    // should be there and is not. A path through an array of objects is not
    // absent: the wrap does not follow it, so whatever the elements hold there
    // went unwrapped unless it was wrapped some other way.
    if (value === undefined || value === null) {
      const across = valuesAcrossArrays(obj, path.split('.'));

      if (across.some((item) => !isWrappedLeaf(item))) {
        unwrappedPaths.push(path);
      }
      continue;
    }

    // Anything else that is not a `SensitiveString`, or an array of them, is
    // unwrapped, whatever its type. Until 2026-09-19 this tested
    // `typeof value === 'string'`, so a declared path holding an array of
    // secrets, or an object, answered `allWrapped: true`: the guard this
    // function's own documentation puts in a caller's path passed, and the
    // values went out in the clear. A config that wrapped nothing was affirmed
    // by both of this module's report functions. An array is reported once,
    // under the declared path, if anything in it is not an instance.
    if (
      !isSensitiveValue(value, 'checkSensitiveFieldsWrapped') &&
      !(Array.isArray(value) && isWrappedArray(value))
    ) {
      unwrappedPaths.push(path);
    }
  }

  return {
    allWrapped: unwrappedPaths.length === 0,
    unwrappedPaths,
  };
}

/**
 * The two wrapping functions made for a class by `wrapFor()`, typed to take the
 * construction options that class takes.
 */
export interface WrapFor<O extends object = SensitiveStringOptions> {
  readonly wrapSensitiveByPath: <T extends object>(obj: T, config: SensitiveFieldConfig<O>) => T;
  readonly wrapSensitiveByClassification: <T extends object>(
    obj: T,
    spec: ClassificationSpec,
    options?: ClassifiedWrapOptions<O>
  ) => T;
}

/**
 * The construction options a class takes: the type of its constructor's fourth
 * parameter, `SensitiveStringOptions` for `SensitiveString` and for a class
 * given the option reader, {@link ClassOptions} for any other.
 */
export type OptionsOf<Cls> = Cls extends abstract new (
  value: string,
  klass: never,
  label?: string,
  options?: infer O
) => unknown
  ? Exclude<O, undefined> extends infer Options extends object
    ? Options
    : ClassOptions
  : ClassOptions;

/**
 * The wrapping functions made for a class: every value they wrap is built under
 * `cls` with the base constructor alone. `wrapSensitiveByPath` and
 * `wrapSensitiveByClassification` are the pair made for `SensitiveString`.
 * The checks and `unwrapSensitiveByPath` build nothing, so they need no class.
 */
export function wrapFor<Cls extends BoundClass>(cls: Cls): WrapFor<OptionsOf<Cls>> {
  const bound = resolveBinding(cls).cls;

  return Object.freeze({
    wrapSensitiveByPath: <T extends object>(obj: T, config: SensitiveFieldConfig<object>): T =>
      wrapByPath(bound, obj, config),
    wrapSensitiveByClassification: <T extends object>(
      obj: T,
      spec: ClassificationSpec,
      options: ClassifiedWrapOptions<object> = {}
    ): T => wrapByClassification(bound, obj, spec, options),
  });
}
