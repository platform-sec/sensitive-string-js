/**
 * Read a field of a provider response, as absent when the only object in its
 * prototype chain that has it is `Object.prototype`.
 *
 * A response field this layer reads is often legitimately absent: AWS sends
 * `SecretBinary` and no `SecretString` for a binary secret, Key Vault can
 * answer without a `value`, an empty Kubernetes Secret has no `data`, and a
 * Vault read that was not wrapped has no `wrap_info`. A plain `response[key]`
 * then reads `Object.prototype`, and a merge of untrusted JSON that wrote
 * `{"__proto__": {"SecretString": "..."}}` anywhere in the process answers
 * for every response at once. Measured before this helper existed, an AWS
 * source handed back the attacker's string, wrapped as the credential, for a
 * secret stored as binary.
 *
 * Anything below `Object.prototype` still counts, so a response built as a
 * class instance, with its fields or getters on the class prototype (a
 * protobuf message, an SDK model), reads as it did. An object with a null
 * prototype has only its own fields. Anything that is not an object reads as
 * absent, so a nested read is one call per level:
 * `responseField(responseField(body, 'data'), 'data')`.
 *
 * The semantics are lite's `ownedField()`, which is internal to lite.
 */
export function responseField<T extends object, K extends keyof T & string>(
  target: T | null | undefined,
  key: K
): T[K] | undefined;
export function responseField(target: unknown, key: string): unknown;
export function responseField(target: unknown, key: string): unknown {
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
