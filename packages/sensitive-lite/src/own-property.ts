/**
 * Assign a value under a key that came from data the library did not create.
 *
 * `JSON.parse('{"__proto__": {"isAdmin": true}}')` yields an object with an
 * own property named `__proto__`, inert on that object. Copying it with
 * `target[key] = value` does not create the same property on the target: the
 * key reaches the `__proto__` accessor on `Object.prototype`, which replaces
 * the target's prototype with the attacker's object, and every property in it
 * becomes inherited. A webhook body wrapped by `wrapSensitiveByPath` then
 * answered `wrapped.isAdmin === true` where the input answered `undefined`,
 * and a shadowed `hasOwnProperty` turned the next call on it into a
 * `TypeError`. The path helpers already refused the name; the copies did not.
 *
 * A defined own data property is what the source had, so it is what the copy
 * gets, and the key survives a round trip through `JSON.stringify` as the key
 * it was. Every other key is assigned as before, so a setter a class declares
 * still runs, which `redactCopy` relies on.
 */
export function assignOwn(target: object, key: string, value: unknown): void {
  if (key === '__proto__') {
    Object.defineProperty(target, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    return;
  }

  (target as Record<string, unknown>)[key] = value;
}

/**
 * Read a field of an object the library did not create, as absent when the
 * only object in its prototype chain that has it is `Object.prototype`.
 *
 * A field a check reads as a permission, or as a fact it matches against an
 * allowlist, is usually absent: a policy that says nothing about masking, a
 * reveal context that names no principal, an environment with no region. A
 * plain `target[key]` then reads `Object.prototype`, and a merge of untrusted
 * JSON that wrote `{"__proto__": {"principal": "svc-a"}}` into it anywhere in
 * the process answers for every such object at once: the destination binding
 * let a reveal through that stated no principal, and a policy with no
 * `allowMask` allowed masking. Read here, that field is absent, as its author
 * left it.
 *
 * Anything below `Object.prototype` still counts, so a policy built as a
 * class instance with a getter, or a context made with `Object.create`, reads
 * as it did. An object with a null prototype has only its own fields.
 */
export function ownedField(target: unknown, key: string): unknown {
  if ((typeof target !== 'object' && typeof target !== 'function') || target === null) {
    return undefined;
  }

  for (
    let level: object | null = target;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    if (Object.hasOwn(level, key)) {
      return (target as Record<string, unknown>)[key];
    }
  }

  return undefined;
}

/**
 * A copy of an options object that holds only what its caller set, for code
 * that reads options a caller usually leaves out.
 *
 * `options.allowInsecureTransport === true`, `options.endpoint ?? DEFAULT` and
 * `const { allowedHosts } = options` all read `Object.prototype` when the
 * caller left the field out. After a merge of untrusted JSON wrote
 * `{"__proto__": {...}}` anywhere in the process, every one of them answers
 * with the attacker's value: a credential sent over plain HTTP, a token sent
 * to another host, a different program spawned. Read through this copy, a
 * field the caller did not set is `undefined`, and the default applies.
 *
 * The copy has a null prototype and every field found on the options object
 * or on a prototype below `Object.prototype`, so an options object built from
 * a class keeps its getters' answers. Each getter runs once, here. `undefined`
 * and `null` give an empty copy, and anything that is not an object is handed
 * back as it is, so the caller's own check still refuses it as before.
 *
 * Shallow: a nested options object is a second call, where it is read.
 */
export function ownOptions<T extends object>(options: T): T;
export function ownOptions<T extends object>(options: T | null | undefined): Partial<T>;
export function ownOptions(options: unknown): unknown {
  if (options === null || options === undefined) {
    return Object.create(null) as object;
  }

  if ((typeof options !== 'object' && typeof options !== 'function') || Array.isArray(options)) {
    return options;
  }

  const copy = Object.create(null) as Record<PropertyKey, unknown>;

  for (
    let level: object | null = options;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    // The keys `Reflect.ownKeys` lists, in its order (strings, then symbols),
    // in two calls that cost about a third of what it did on Node 22 for a
    // small object literal, which every options object is.
    for (const key of Object.getOwnPropertyNames(level)) {
      if (key !== 'constructor' && !Object.hasOwn(copy, key)) {
        copy[key] = Reflect.get(options, key) as unknown;
      }
    }

    for (const key of Object.getOwnPropertySymbols(level)) {
      if (!Object.hasOwn(copy, key)) {
        copy[key] = Reflect.get(options, key) as unknown;
      }
    }
  }

  return copy;
}

/** How much of an unread key's name a refusal quotes. */
const MAX_KEY_NAME = 64;

/**
 * Refuse a key of an options or config object that nothing reads, naming it.
 *
 * A key nobody reads is a constraint the caller believes they set: `{ klass,
 * ttl }` where `{ klass, options: { ttl } }` was meant wrapped every value with
 * no deadline, and a middleware's `options` beside its `fields` was dropped the
 * same way. Every string key below `Object.prototype` is checked, as
 * {@link ownOptions} takes them, inherited and non-enumerable ones included;
 * `constructor` and a key set to `undefined` are taken as absent. A polluted
 * `Object.prototype` is not walked, so it cannot make every object refuse.
 *
 * @param given - The object to check; `undefined` passes
 * @param known - The keys its reader reads
 * @param where - What it is, for the message: `sensitiveBody.fields['password']`
 * @throws TypeError If `given` is neither an object nor `undefined`, or holds
 *   a key not in `known`. The message names the key, never a value
 */
export function refuseUnreadKeys(given: unknown, known: readonly string[], where: string): void {
  if (given === undefined) {
    return;
  }

  if (given === null || typeof given !== 'object' || Array.isArray(given)) {
    throw new TypeError(`${where} must be an object`);
  }

  for (
    let level: object | null = given;
    level !== null && level !== Object.prototype;
    level = Object.getPrototypeOf(level) as object | null
  ) {
    for (const name of Object.getOwnPropertyNames(level)) {
      // A name `Object.prototype` has, `constructor` among them, is skipped: an
      // object from another realm has that realm's `Object.prototype` below it.
      if (known.includes(name) || Object.hasOwn(Object.prototype, name)) {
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
