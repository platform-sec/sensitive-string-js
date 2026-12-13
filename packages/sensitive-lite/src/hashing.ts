/**
 * Digests of a protected value, as functions of the value.
 *
 * `SensitiveString` has them as the `hash()` and `hmac()` members, which fill a
 * missing context from the ambient one; a class from `createSensitive()` has
 * them here. The planning and the digests themselves live in `hash.ts`.
 */

import { registerLibraryFile } from './library-files.js';
import {
  applyHash,
  applyHmac,
  hashAuditDetails,
  hashLabel,
  hmacAuditDetails,
  planHash,
  requireHmacKey,
} from './hash.js';
import {
  deriveSensitiveString,
  livePolicyOf,
  readExposedBytes,
  requireOneBinding,
  Sensitive,
  isSensitiveValue,
  refuseForeignCopy,
  refuseLongLabel,
} from './sensitive-string.js';
import type {
  HashAlgorithm,
  HashOptions,
  HmacOptions,
  RevealContext,
  SensitivityClass,
} from './types.js';

// These run between the caller and the gate, so a stack development mode
// captures drops their frames along with the gate's.
registerLibraryFile();

/**
 * Refuse a digest when the class policy forbids one.
 *
 * `advisory.allowHash` has been declared since the beginning and read by
 * nothing. This is what reads it. `undefined` allows, which is the opposite
 * of how `allowSendToExternal` is read and is deliberate: hashing is the
 * operation this library wants used in place of holding a value, so the flag
 * exists to forbid it for a class where even a digest is too much, not to
 * require permission for the safe path.
 */
function requireHashingAllowed(
  value: Sensitive<SensitivityClass>,
  operation: 'hash' | 'hmac'
): void {
  if (livePolicyOf(value).advisory?.allowHash === false) {
    const label = value.label !== undefined ? ` (${value.label})` : '';
    throw new Error(
      `${operation}: hashing is not allowed for sensitivity class ` +
        `'${value.klass}'${label}; its policy sets advisory.allowHash: false`
    );
  }
}

/**
 * A one-way digest of the value, as a protected value.
 *
 * For a lookup key, a deduplication key, or a correlation token: something
 * derived from the value that can be stored or compared without storing the
 * value. It is an exposure like any other, so it runs the class policy, fires
 * the audit hook with `operation: 'hash'`, counts against a reveal budget,
 * and refuses on an expired or revoked value.
 *
 * ⚠️ This is not password hashing. The digest is fast to compute, which is
 * the one property a stored password must not have: a wordlist runs through
 * SHA-256 at billions of guesses a second, and a salt does not slow that down
 * for the attacker who has the salt, which is everyone holding the record.
 * Use `hashForStorage` from `@platform-sec/sensitive-string-kdf`.
 *
 * The result is always `credential`, whatever the source class was, because a
 * digest of a value an attacker can guess is a copy of that value behind a
 * lookup table, and one that correlates the same subject across every system
 * that stores it. It carries the deadline, the reveal budget and the
 * revocation of the value it came from, for the same reason.
 *
 * @param value - The value to read.
 * @param algorithm - One of sha256, sha384, sha512, sha3-256, sha3-512.
 * @param options - Salt and digest encoding.
 * @param ctx - Reveal context for authorization and auditing.
 * @throws Error If the class policy sets `advisory.allowHash: false`, or the algorithm is broken or unavailable in this Node build.
 * @throws TypeError If the algorithm, encoding, salt or options object has the wrong type.
 * @throws RangeError If the salt is empty.
 *
 * @example
 * ```ts
 * const token = new Bound(raw, 'credential', 'session_token');
 * const lookupKey = hash(token, 'sha256', {}, ctx);   // Sensitive<'credential'>
 * await db.sessions.findUnique({ where: { tokenHash: lookupKey.reveal(ctx) } });
 * ```
 */
export function hash(
  value: Sensitive<SensitivityClass>,
  algorithm: HashAlgorithm,
  options: HashOptions = {},
  ctx: RevealContext | undefined
): Sensitive<'credential'> {
  requireHashingAllowed(value, 'hash');

  // Options are validated before the value is read, so a rejected call leaves
  // no audit record and charges nothing for a digest that was never taken.
  const plan = planHash('hash', algorithm, options);
  refuseLongLabel(hashLabel(value.label, 'hash'), 'hash');
  // Bytes, zeroed after: a sealed value never becomes a string, and the digest
  // costs the same whatever characters the value holds.
  const raw = readExposedBytes(value, ctx, hashAuditDetails(plan));
  let digest: string;

  try {
    digest = applyHash(raw, plan);
  } finally {
    raw.fill(0);
  }

  return deriveSensitiveString(digest, 'credential', hashLabel(value.label, 'hash'), [value]);
}

/**
 * A keyed one-way digest of the value, as a protected value.
 *
 * The version of `hash()` to reach for when the value is something an
 * attacker can enumerate: an email address, a phone number, a card number, a
 * six-digit code. A salt stops precomputation and nothing else, because the
 * salt sits beside the digest in the same record; a key that the attacker
 * does not have is what makes the digest unanswerable, and it is also what
 * stops the same subject being correlated across two systems that both
 * store one.
 *
 * The key may itself be protected, and then it is read through its own gate:
 * its policy, its audit hook, its budget and its revocation all apply, and
 * the result carries the constraints of the value and the key both. Using a
 * value as a key reads it.
 *
 * @param value - The value to read.
 * @param algorithm - One of sha256, sha384, sha512, sha3-256, sha3-512.
 * @param key - At least 16 bytes. 32 bytes from `randomBytes` or a secrets manager is the recommendation.
 * @param options - Digest encoding.
 * @param ctx - Reveal context for authorization and auditing, for the key's read and the value's.
 * @throws Error If the class policy sets `advisory.allowHash: false`, or the algorithm is broken or unavailable in this Node build.
 * @throws TypeError If the algorithm, encoding, key or options object has the wrong type, or a salt is supplied.
 * @throws RangeError If the key is shorter than 16 bytes.
 *
 * @example
 * ```ts
 * const email = new Bound('jane@example.com', 'sensitive', 'email');
 * const pseudonym = hmac(email, 'sha256', process.env.CORRELATION_KEY!, {}, ctx);
 * ```
 */
export function hmac(
  value: Sensitive<SensitivityClass>,
  algorithm: HashAlgorithm,
  key: string | Uint8Array | Sensitive<SensitivityClass>,
  options: HmacOptions = {},
  ctx: RevealContext | undefined
): Sensitive<'credential'> {
  refuseForeignCopy(value, 'hmac');
  const sources: Sensitive<SensitivityClass>[] = isSensitiveValue(key, 'hmac')
    ? [value, key]
    : [value];

  // Before anything is read, as `concat()` checks: a value that is not one, or
  // a protected key of another binding, would otherwise have its key read,
  // audited and charged, and then the derivation refuse.
  requireOneBinding(sources);
  requireHashingAllowed(value, 'hmac');

  const plan = planHash('hmac', algorithm, options);
  refuseLongLabel(hashLabel(value.label, 'hmac'), 'hmac');
  const details = hmacAuditDetails(plan, key instanceof Sensitive);

  // The key is read and measured before the value is, which is the one place
  // an operation puts an argument ahead of the value it operates on. A key
  // below the floor is a call that will not produce a digest, and refusing it
  // after the value had been read would charge an exposure for nothing.
  // A protected key and the value are read as bytes and zeroed after, as in
  // `hash()`; a key the caller passed as bytes is theirs and left alone.
  const readKey = key instanceof Sensitive ? readExposedBytes(key, ctx, details) : undefined;
  let digest: string;

  try {
    const keyBytes = requireHmacKey(readKey ?? key);
    const raw = readExposedBytes(value, ctx, details);

    try {
      digest = applyHmac(raw, keyBytes, plan);
    } finally {
      raw.fill(0);
    }
  } finally {
    readKey?.fill(0);
  }

  return deriveSensitiveString(digest, 'credential', hashLabel(value.label, 'hmac'), sources);
}
