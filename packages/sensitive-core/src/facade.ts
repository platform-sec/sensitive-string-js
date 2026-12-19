/**
 * `SensitiveString`: the class core exports, and the only one most code names.
 *
 * It is the lean base class `Sensitive` bound to the process-wide policy
 * registry, with every gated member's context made optional again and filled,
 * when the caller passes none, from the ambient context `withRevealContext()`
 * sets. The base requires the context on every member that runs the gate and
 * never reads an ambient one, so code written against it states the missing
 * context where review sees it; this class keeps today's signatures, and
 * today's fallback, for the code already written against them. This file and
 * the functions made for this class (`facade-template.ts`, `facade-wrap.ts`,
 * `facade-worker.ts`) are the only readers of the ambient store.
 *
 * The operations are members here and nowhere else: the base carries none of
 * them, and a class from `createSensitive()` calls them as functions of the
 * value (`strings.ts`, `regex.ts`, `hashing.ts`, `masking.ts`). Each member
 * here is that function called on this value with the context filled.
 *
 * Bound in its own static block rather than by a call beside it, so the binding
 * is part of the class definition: importing the class is importing the binding,
 * and no bundler can drop one without the other. Values the package builds from
 * a `SensitiveString`, derivatives and rebuilt copies alike, are built under this
 * class with the base constructor alone, so they are instances of it and a
 * user's subclass constructor never runs for them.
 */

import { getCurrentRevealContext } from './context.js';
import { bindSensitive, Sensitive } from '@platform-sec/sensitive-string-lite';
import { registryPolicies } from '@platform-sec/sensitive-string-lite/registry';
import { sensitiveStringOptions } from '@platform-sec/sensitive-string-lite/options';
import { environmentGuardKind } from '@platform-sec/sensitive-string-lite/environment';
import { destinationGuardKind } from '@platform-sec/sensitive-string-lite/destination';
import { releaseGuardKind } from '@platform-sec/sensitive-string-lite/release';
import * as devModeEntry from '@platform-sec/sensitive-string-lite/dev-mode';
import type { DevInfo } from '@platform-sec/sensitive-string-lite/dev-mode';
import { memoryHygieneObserver } from '@platform-sec/sensitive-string-lite/hygiene';
import * as sealingEntry from '@platform-sec/sensitive-string-lite/sealing';
import { redactionValueObserver } from '@platform-sec/sensitive-string-lite/redaction-observer';
import * as budgetEntry from '@platform-sec/sensitive-string-lite/budget';
import * as revocationEntry from '@platform-sec/sensitive-string-lite/revocation';
import * as ttlEntry from '@platform-sec/sensitive-string-lite/ttl';
import * as hashEntry from '@platform-sec/sensitive-string-lite/hash';
import * as maskEntry from '@platform-sec/sensitive-string-lite/mask';
import * as regexEntry from '@platform-sec/sensitive-string-lite/regex';
import * as stringsEntry from '@platform-sec/sensitive-string-lite/strings';
import type {
  HashAlgorithm,
  HashOptions,
  HmacOptions,
  MaskOptions,
  RenewalOptions,
  RevealContext,
  ClassOptions,
  SensitiveStringOptions,
  SensitivityClass,
  SerializedSensitiveString,
} from '@platform-sec/sensitive-string-lite';

/**
 * Every function a member below calls, read from its entry module once, here,
 * rather than at each call.
 *
 * This package is built as CommonJS, where a name an entry module re-exports
 * is a getter on that module's `exports`, and defining a getter over a name
 * already assigned puts the object in dictionary mode. A member that called
 * `strings.substring(...)` through the import paid a hash lookup and a getter
 * call the engine does not inline, on every call: 10 to 30 ns a member, 15% of
 * a `substring()`. An entry's functions are declarations, never reassigned, so
 * a copy taken at load is what the getter would have answered.
 */
const { devInfo, devModeObserver, registerLibraryFile } = devModeEntry;
const { isSealed, sealedStorage } = sealingEntry;
const { budgetGuardKind, isExhausted, revealsRemaining } = budgetEntry;
const { isRevoked, processRevocations, revocationGuardKind, revocationReason, revoke, revokedAt } =
  revocationEntry;
const { expiresAt, isExpired, isRenewable, renew, renewalCount, ttlGuardKind, ttlRemaining } =
  ttlEntry;
const hashing = { ...hashEntry };
const masking = { ...maskEntry };
const regex = { ...regexEntry };
const strings = { ...stringsEntry };

// Every override here runs the base's member, so a stack development mode
// captures would otherwise name this file instead of the caller.
registerLibraryFile();

/**
 * The context a member runs under: the one passed, or the ambient one when the
 * call passed none. Read once per call, before the base's member runs, so every
 * value a member reads, `equals()`'s other operand and `hmac()`'s key included,
 * is read under the same context, as it was when the base read the store.
 */
function orAmbient(ctx: RevealContext | undefined): RevealContext | undefined {
  return ctx ?? getCurrentRevealContext() ?? undefined;
}

export class SensitiveString<C extends SensitivityClass = 'sensitive'> extends Sensitive<C> {
  static {
    // Development mode, the redaction observers and memory hygiene, each read
    // live at every event, so `setDevMode()`, `observeRedactions()` and
    // `setMemoryHygiene()` reach this class's values as they always have. The
    // hygiene observer is last because it may freeze the value. Sealed storage
    // reads `setSealing()` at each construction the same way.
    bindSensitive(this, {
      policies: registryPolicies,
      // In the order the wire was decoded in before they were kinds.
      kinds: [
        environmentGuardKind,
        destinationGuardKind,
        ttlGuardKind,
        releaseGuardKind,
        budgetGuardKind,
        revocationGuardKind,
      ],
      options: sensitiveStringOptions,
      // The lists `revokeByLabel()` and `revokeByPattern()` write.
      revocations: processRevocations,
      observers: [devModeObserver, redactionValueObserver, memoryHygieneObserver],
      storage: sealedStorage,
    });
  }

  /**
   * Create a SensitiveString. It takes every option `Sensitive` takes and the
   * ones that build its built-in guards (`ttl`, `maxReveals`, `restrictions`,
   * `destinations`, `releasedBy`, `revocationRegistry` and the rest), which
   * any other class refuses; see `SensitiveStringOptions`.
   *
   * Declared here rather than inherited so its type admits those options: the
   * base's admits only `guards` and `sealed`, and types the rest out. At
   * runtime it gives the class its `length` of 4, which an inherited
   * constructor would not.
   */
  constructor(value: string, klass: C, label?: string, options?: SensitiveStringOptions) {
    // The base's type refuses these options; the facade's binding reads them.
    super(value, klass, label, options as ClassOptions);
  }

  /**
   * Function form, for a class from `createSensitive()` given `devModeObserver`:
   * `devInfo(value)`, from lite's `/dev-mode`.
   *
   * What development mode recorded about this value, or `undefined`.
   *
   * `undefined` unless development mode is on and was on when this value was
   * constructed, so a production build reads `undefined` here rather than
   * failing on a missing property. The record holds no part of the raw value:
   * when the value was made, where it was made, how often it has been exposed
   * and from where.
   *
   * @see setDevMode
   */
  get __devInfo(): DevInfo | undefined {
    return devInfo(this);
  }

  /**
   * Function form, for a class from `createSensitive()` given `sealedStorage`:
   * `isSealed(value)`, from lite's `/sealing`.
   *
   * Whether this value is held as ciphertext rather than as a string.
   *
   * Decided once, at construction, from the `sealed` option or the process
   * default, and never afterwards. A derivative reports `true` when any value
   * it was built from does.
   *
   * `false` in a process that never configured sealing, and `false` on a value
   * whose `sealed: true` fell back because sealing was unavailable and `strict`
   * was off. There is no state in which this reports `true` for a value holding
   * a plaintext string.
   */
  get isSealed(): boolean {
    return isSealed(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `revealsRemaining(value)`, from lite's `/budget`.
   *
   * Exposures still allowed before `maxReveals` is reached, or `undefined`
   * when this value sets no lifetime limit. A class from `createSensitive()`
   * reads the same through the exported `revealsRemaining(value)`.
   *
   * A derived value reports the smallest remaining budget among the values it
   * was built from, which is the one that will refuse first.
   */
  get revealsRemaining(): number | undefined {
    return revealsRemaining(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `isExhausted(value)`, from lite's `/budget`.
   *
   * Whether the lifetime limit has been reached, so no further exposure is
   * possible. Permanent: nothing resets a reveal count. A class from
   * `createSensitive()` reads the same through the exported `isExhausted(value)`.
   *
   * A rate limit does not make a value exhausted, because waiting clears it.
   */
  isExhausted(): boolean {
    return isExhausted(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `expiresAt(value)`, from lite's `/ttl`.
   *
   * The deadline after which this value can no longer be read, if it has one.
   *
   * A derived value carries the deadlines of every value it came from, and this
   * reports the earliest of them: a substring of an expired OTP is expired, and
   * a concatenation is only usable while both of its operands are.
   *
   * Returns a copy, so the deadline cannot be moved through it.
   */
  get expiresAt(): Date | undefined {
    return expiresAt(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `isExpired(value)`, from lite's `/ttl`.
   *
   * Whether the deadline has passed. A value is not usable at its own deadline.
   *
   * The first detection fires the `onExpire` callback of every expired source.
   */
  isExpired(): boolean {
    return isExpired(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `ttlRemaining(value)`, from lite's `/ttl`.
   *
   * Milliseconds until the deadline, `-1` once it has passed, or `undefined`
   * when this value does not expire.
   */
  ttlRemaining(): number | undefined {
    return ttlRemaining(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `isRenewable(value)`, from lite's `/ttl`.
   *
   * Whether `renew()` would be accepted right now.
   *
   * Renewal needs a deadline to extend, permission from the class policy and
   * the construction options, an unexhausted renewal budget, and ownership of
   * the deadline: a derived value cannot renew one it shares.
   */
  isRenewable(): boolean {
    return isRenewable(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `renewalCount(value)`, from lite's `/ttl`.
   *
   * How many times this value has extended the deadline it owns.
   *
   * A derived value owns no deadline and reports `0`, however often the value
   * it came from has been renewed.
   */
  get renewalCount(): number {
    return renewalCount(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `renew(value, additionalTtl, options, ctx)`, from lite's `/ttl`.
   *
   * Extend the deadline, when the class policy and the construction options
   * allow it.
   *
   * An expired value extends from now rather than from its lapsed deadline, so
   * a sliding session that missed a heartbeat is granted the full duration.
   * Reviving a value this way is why `allowRenewal` defaults to `false` for
   * `credential` and why a policy may forbid it outright.
   *
   * The extension is audited before it takes effect, so an audit sink that
   * throws stops it, and a refused renewal leaves no record of one that never
   * happened. Renewing is not a read: it does not disclose the value, and it
   * works on an expired one. It does not work on a revoked one, or on one this
   * environment may not read, because neither of those is a lapsed deadline:
   * both say the value must not be used here, and extending its life is using
   * it.
   *
   * @param additionalTtl - Milliseconds to add. Must be positive.
   * @param options - `maxExtension` clamps the resulting deadline.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @throws ClearedSensitiveValueError If the value, or one it was derived from, has been cleared.
   * @throws RenewalNotAllowedError If renewal is refused, or a cap leaves no room to extend.
   * @throws RangeError If `additionalTtl` is not a positive, finite number.
   * @throws RevokedSensitiveValueError If the value has been revoked.
   * @throws EnvironmentRestrictedError If this environment may not read the value.
   *
   * @example
   * ```ts
   * const session = new SensitiveString(token, 'sensitive', 'session', { ttl: 15 * 60_000 });
   * session.renew(15 * 60_000, { maxExtension: absoluteSessionDeadline });
   * ```
   */
  renew(additionalTtl: number, options: RenewalOptions = {}, ctx?: RevealContext): void {
    renew(this, additionalTtl, options, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `revoke(value, reason, ctx)`, from lite's `/revocation`.
   *
   * Stop this value from being read, permanently.
   *
   * There is no way back. Nothing lifts a revocation: not a policy, not a new
   * options object, not a round trip through the wire format.
   *
   * Revocation runs along derivation edges in both directions. Every value this
   * one was derived from is revoked too, and so is everything else derived from
   * those, because a derivative is made of its sources' material: a leaked
   * substring is a leaked secret. Refusing to revoke through the handle a
   * caller happens to be holding would fail open in exactly the incident this
   * exists for, which is why this is the one piece of shared state a derived
   * value may write, where `renew()` refuses.
   *
   * Nothing may refuse a revocation, so no policy hook is consulted and the
   * audit record is reported after the fact, with anything the sink throws
   * swallowed. `renew()` audits first for the opposite reason.
   *
   * Revoking an already-revoked value changes nothing and reports nothing: the
   * first reason and timestamp stand, because a revocation is a fact that
   * already happened.
   *
   * @param reason - Why, for the error message and the audit record. Developer
   *   text: it must not carry any part of the protected value.
   * @param ctx - Reveal context for auditing; the ambient one when omitted.
   * @throws TypeError If `reason` is not a string.
   *
   * @example
   * ```ts
   * apiKey.revoke('Rotated 2026-08-01');
   * apiKey.reveal(); // throws RevokedSensitiveValueError
   * ```
   */
  revoke(reason: string, ctx?: RevealContext): void {
    revoke(this, reason, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `isRevoked(value)`, from lite's `/revocation`.
   *
   * Whether this value has been revoked, by any of the four sources: its own
   * `revoke()`, the process-global label and pattern lists, or the registry it
   * was constructed with.
   *
   * `true` as well when a registry it was given cannot be reached, because a
   * value whose revocation cannot be checked is not one to hand out.
   */
  get isRevoked(): boolean {
    return isRevoked(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `revocationReason(value)`, from lite's `/revocation`.
   *
   * Why this value was revoked, or `undefined` when it was not.
   *
   * The reason recorded by whichever source refused first. For a value revoked
   * through several of them, that is the one observed earliest rather than the
   * one highest in any precedence order: a latched revocation is a fact that
   * already happened.
   */
  get revocationReason(): string | undefined {
    return revocationReason(this);
  }

  /**
   * Function form, for a class from `createSensitive()`: `revokedAt(value)`, from lite's `/revocation`.
   *
   * When this value was revoked, or `undefined` when it was not.
   *
   * For a label or pattern revocation this is when the list was written, not
   * when this value first noticed.
   */
  get revokedAt(): Date | undefined {
    return revokedAt(this);
  }

  static override deserialize<C extends SensitivityClass>(serialized: unknown): SensitiveString<C> {
    return super.deserialize<C>(serialized) as SensitiveString<C>;
  }

  static override fromBuffer<C extends SensitivityClass>(
    bytes: Buffer,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): SensitiveString<C> {
    return super.fromBuffer<C>(bytes, klass, label, options as ClassOptions) as SensitiveString<C>;
  }

  static override fromOptional<C extends SensitivityClass>(
    value: string | null | undefined,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): SensitiveString<C> | null {
    return super.fromOptional<C>(
      value,
      klass,
      label,
      options as ClassOptions
    ) as SensitiveString<C> | null;
  }

  /**
   * Destroy this instance's copy of the plaintext; see `Sensitive.clear()`.
   * Audited under the context passed, or the ambient one.
   */
  override clear(ctx?: RevealContext): void {
    super.clear(orAmbient(ctx));
  }

  override reveal(ctx?: RevealContext): string {
    return super.reveal(orAmbient(ctx));
  }

  override revealBytes(ctx?: RevealContext): Buffer {
    return super.revealBytes(orAmbient(ctx));
  }

  override serialize(ctx?: RevealContext): SerializedSensitiveString {
    return super.serialize(orAmbient(ctx));
  }

  override equals(other: string | Sensitive<SensitivityClass>, ctx?: RevealContext): boolean {
    return super.equals(other, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `mask(value, options, ctx)`, from lite's `/mask`.
   *
   * Returns a partially masked rendering of the value, for display.
   *
   * This is a partial reveal: it runs the same authorization and audit hooks as
   * `reveal()`, and the audit record says `operation: 'mask'` so a log can tell
   * the two apart. The result is a plain string and is not protected; it is
   * meant for a support screen, a confirmation prompt, or a log line, not for
   * further processing.
   *
   * The rendering must hide at least `minMasked` characters, which defaults to
   * 4 for `sensitive` and 8 for `credential` and may only be raised. Positional
   * masking clamps what it shows to satisfy the floor; a strategy that cannot
   * reach it, including one applied to a value of the wrong shape, falls back
   * to the class's full redaction. Counts are code points, and the length of
   * the value is disclosed by construction.
   *
   * @param options - Positional bounds or a format strategy. Defaults to hiding everything.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @throws Error If the class policy sets `allowMask: false`, as `credential` does by default.
   * @throws TypeError If an option has the wrong type or names an unknown strategy.
   * @throws RangeError If a count is not a whole number, or `minMasked` is below the class floor.
   *
   * @example
   * ```ts
   * const key = new SensitiveString('sk_live_abc123xyz9', 'sensitive', 'api_key');
   * key.mask({ showFirst: 2, showLast: 4 }); // 'sk************xyz9'
   *
   * const email = new SensitiveString('jane@example.com', 'sensitive', 'email');
   * email.mask({ strategy: 'email' }); // 'j***@e******.com'
   * ```
   */
  mask(options: MaskOptions = {}, ctx?: RevealContext): string {
    return masking.mask(this, options, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `hash(value, algorithm, options, ctx)`, from lite's `/hash`.
   *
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
   * @param algorithm - One of sha256, sha384, sha512, sha3-256, sha3-512.
   * @param options - Salt and digest encoding.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @throws Error If the class policy sets `advisory.allowHash: false`, or the algorithm is broken or unavailable in this Node build.
   * @throws TypeError If the algorithm, encoding, salt or options object has the wrong type.
   * @throws RangeError If the salt is empty.
   *
   * @example
   * ```ts
   * const token = new SensitiveString(raw, 'credential', 'session_token');
   * const lookupKey = token.hash('sha256');            // SensitiveString<'credential'>
   * await db.sessions.findUnique({ where: { tokenHash: lookupKey.reveal() } });
   * ```
   */
  hash(
    algorithm: HashAlgorithm,
    options: HashOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return hashing.hash(this, algorithm, options, orAmbient(ctx)) as SensitiveString<'credential'>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `hmac(value, algorithm, key, options, ctx)`, from lite's `/hash`.
   *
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
   * @param algorithm - One of sha256, sha384, sha512, sha3-256, sha3-512.
   * @param key - At least 16 bytes. 32 bytes from `randomBytes` or a secrets manager is the recommendation.
   * @param options - Digest encoding.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @throws Error If the class policy sets `advisory.allowHash: false`, or the algorithm is broken or unavailable in this Node build.
   * @throws TypeError If the algorithm, encoding, key or options object has the wrong type, or a salt is supplied.
   * @throws RangeError If the key is shorter than 16 bytes.
   *
   * @example
   * ```ts
   * const email = new SensitiveString('jane@example.com', 'sensitive', 'email');
   * const pseudonym = email.hmac('sha256', process.env.CORRELATION_KEY!);
   * ```
   */
  hmac(
    algorithm: HashAlgorithm,
    key: string | Uint8Array | Sensitive<SensitivityClass>,
    options: HmacOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return hashing.hmac(
      this,
      algorithm,
      key,
      options,
      orAmbient(ctx)
    ) as SensitiveString<'credential'>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `concat(value, other, ctx)`, from lite's `/strings`.
   *
   * Concatenate with another string or SensitiveString.
   *
   * Inherits the most restrictive sensitivity class.
   * Labels are combined with '/' separator.
   *
   * @param other - The value to append.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  concat<D extends SensitivityClass>(
    other: string | Sensitive<D>,
    ctx?: RevealContext
  ): SensitiveString<SensitivityClass> {
    return strings.concat(this, other, orAmbient(ctx)) as SensitiveString<SensitivityClass>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `map(value, fn, ctx)`, from lite's `/strings`.
   *
   * Map over the raw value, producing a new SensitiveString.
   * The transformation function receives the raw value.
   *
   * @param fn - Transformation function
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @returns A new SensitiveString with the transformed value, preserving class and label
   * @throws If policy checking fails (e.g., context required but not provided).
   */
  map(fn: (value: string) => string, ctx?: RevealContext): SensitiveString<C> {
    return strings.map(this, fn, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `reclassify(value, newKlass, newLabel, ctx)`, from lite's `/strings`.
   *
   * Reclassify this value with a different sensitivity class and/or label.
   * Creates a new SensitiveString with the same value but different class/label.
   *
   * @param newKlass - The new sensitivity class
   * @param newLabel - Optional new label (if undefined, preserves existing label)
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @returns A new SensitiveString with the new class
   * @throws If policy checking fails (e.g., context required but not provided).
   *
   * @remarks
   * Use with caution - this bypasses the automatic class escalation logic.
   */
  reclassify<D extends SensitivityClass>(
    newKlass: D,
    newLabel?: string,
    ctx?: RevealContext
  ): SensitiveString<D> {
    return strings.reclassify(this, newKlass, newLabel, orAmbient(ctx)) as SensitiveString<D>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `substring(value, start, end, ctx)`, from lite's `/strings`.
   *
   * Create a substring, preserving sensitivity class and label.
   *
   * @param start - Start index.
   * @param end - Optional end index.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   * @throws If policy checking fails (e.g., context required but not provided).
   */
  substring(start: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return strings.substring(this, start, end, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `slice(value, start, end, ctx)`, from lite's `/strings`.
   *
   * Extract a section of the value, preserving sensitivity and label.
   *
   * @param start - Zero-based start index. Negative indices count from the end.
   * @param end - Optional exclusive end index.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  slice(start?: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return strings.slice(this, start, end, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `trim(value, ctx)`, from lite's `/strings`.
   *
   * Remove whitespace from both ends, preserving sensitivity and label.
   *
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  trim(ctx?: RevealContext): SensitiveString<C> {
    return strings.trim(this, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `trimStart(value, ctx)`, from lite's `/strings`.
   *
   * Remove leading whitespace, preserving sensitivity and label.
   *
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  trimStart(ctx?: RevealContext): SensitiveString<C> {
    return strings.trimStart(this, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `trimEnd(value, ctx)`, from lite's `/strings`.
   *
   * Remove trailing whitespace, preserving sensitivity and label.
   *
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  trimEnd(ctx?: RevealContext): SensitiveString<C> {
    return strings.trimEnd(this, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `toLowerCase(value, ctx)`, from lite's `/strings`.
   *
   * Convert the value to lowercase, preserving sensitivity and label.
   *
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  toLowerCase(ctx?: RevealContext): SensitiveString<C> {
    return strings.toLowerCase(this, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `toUpperCase(value, ctx)`, from lite's `/strings`.
   *
   * Convert the value to uppercase, preserving sensitivity and label.
   *
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  toUpperCase(ctx?: RevealContext): SensitiveString<C> {
    return strings.toUpperCase(this, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `padStart(value, targetLength, padString, ctx)`, from lite's `/strings`.
   *
   * Pad the start of the value to a target length.
   *
   * @param targetLength - Desired result length.
   * @param padString - String used for padding.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  padStart(targetLength: number, padString?: string, ctx?: RevealContext): SensitiveString<C> {
    return strings.padStart(this, targetLength, padString, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `padEnd(value, targetLength, padString, ctx)`, from lite's `/strings`.
   *
   * Pad the end of the value to a target length.
   *
   * @param targetLength - Desired result length.
   * @param padString - String used for padding.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  padEnd(targetLength: number, padString?: string, ctx?: RevealContext): SensitiveString<C> {
    return strings.padEnd(this, targetLength, padString, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `charAt(value, index, ctx)`, from lite's `/strings`.
   *
   * Return the character at an index as a protected value.
   *
   * An out-of-range index returns a protected empty string, matching String.charAt().
   *
   * @param index - Zero-based character index.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  charAt(index: number, ctx?: RevealContext): SensitiveString<C> {
    return strings.charAt(this, index, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `at(value, index, ctx)`, from lite's `/strings`.
   *
   * Return the character at an index as a protected value.
   *
   * @param index - Character index. Negative indices count from the end.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  at(index: number, ctx?: RevealContext): SensitiveString<C> | undefined {
    return strings.at(this, index, orAmbient(ctx)) as SensitiveString<C> | undefined;
  }

  /**
   * Function form, for a class from `createSensitive()`: `startsWith(value, searchString, position, ctx)`, from lite's `/strings`.
   *
   * Test whether the value begins with a string.
   *
   * Partial queries are disabled for credentials by default because their
   * results can be used as a character-by-character oracle.
   *
   * @param searchString - Prefix to find.
   * @param position - Position at which to begin searching.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  startsWith(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return strings.startsWith(this, searchString, position, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `endsWith(value, searchString, endPosition, ctx)`, from lite's `/strings`.
   *
   * Test whether the value ends with a string.
   *
   * @param searchString - Suffix to find.
   * @param endPosition - End position to use for the search.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  endsWith(searchString: string, endPosition?: number, ctx?: RevealContext): boolean {
    return strings.endsWith(this, searchString, endPosition, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `includes(value, searchString, position, ctx)`, from lite's `/strings`.
   *
   * Test whether the value contains a string.
   *
   * @param searchString - String to find.
   * @param position - Position at which to begin searching.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  includes(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return strings.includes(this, searchString, position, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `indexOf(value, searchString, position, ctx)`, from lite's `/strings`.
   *
   * Find the first index of a string in the value.
   *
   * @param searchString - String to find.
   * @param position - Position at which to begin searching.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  indexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return strings.indexOf(this, searchString, position, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `lastIndexOf(value, searchString, position, ctx)`, from lite's `/strings`.
   *
   * Find the last index of a string in the value.
   *
   * @param searchString - String to find.
   * @param position - Position at which to begin searching backward.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  lastIndexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return strings.lastIndexOf(this, searchString, position, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `testPattern(value, pattern, ctx)`, from lite's `/regex`.
   *
   * Test whether a regular expression matches the value.
   *
   * Regex tests are partial queries and are disabled for credentials by default
   * because caller-controlled patterns can form a powerful content oracle.
   *
   * @param pattern - Regular expression to test.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  test(pattern: RegExp, ctx?: RevealContext): boolean {
    return regex.testPattern(this, pattern, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `searchPattern(value, pattern, ctx)`, from lite's `/regex`.
   *
   * Find the index of the first regular-expression match.
   *
   * This is a partial query and is disabled for credentials by default.
   *
   * @param pattern - Regular expression to search for.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  search(pattern: RegExp, ctx?: RevealContext): number {
    return regex.searchPattern(this, pattern, orAmbient(ctx));
  }

  /**
   * Function form, for a class from `createSensitive()`: `matchPattern(value, pattern, ctx)`, from lite's `/regex`.
   *
   * Return regular-expression matches as protected values.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * Native match metadata such as `input` is intentionally omitted because it
   * contains the complete raw value. Unmatched optional captures are omitted.
   *
   * @param pattern - Regular expression to match.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  match(pattern: RegExp, ctx?: RevealContext): SensitiveString<C>[] | null {
    return regex.matchPattern(this, pattern, orAmbient(ctx)) as SensitiveString<C>[] | null;
  }

  /**
   * Function form, for a class from `createSensitive()`: `matchGroups(value, pattern, ctx)`, from lite's `/regex`.
   *
   * Return named regular-expression groups as protected values.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * A successful match without named groups returns an empty, null-prototype
   * object. Named groups that did not participate in the match are omitted.
   *
   * @param pattern - Regular expression containing optional named groups.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  matchGroups(pattern: RegExp, ctx?: RevealContext): Record<string, SensitiveString<C>> | null {
    return regex.matchGroups(this, pattern, orAmbient(ctx)) as Record<
      string,
      SensitiveString<C>
    > | null;
  }

  /**
   * Function form, for a class from `createSensitive()`: `matchAll(value, pattern, ctx)`, from lite's `/regex`.
   *
   * Return every regular-expression match as an iterator of protected arrays.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * The pattern must have the global (`g`) flag, matching native String.matchAll
   * requirements. Match metadata containing the complete input is omitted.
   *
   * @param pattern - Global regular expression to match.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  matchAll(pattern: RegExp, ctx?: RevealContext): IterableIterator<SensitiveString<C>[]> {
    return regex.matchAll(this, pattern, orAmbient(ctx)) as IterableIterator<SensitiveString<C>[]>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `split(value, separator, limit, ctx)`, from lite's `/strings`.
   *
   * Split the value into protected parts.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * @param separator - String or regular expression used to divide the value.
   * @param limit - Maximum number of results.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  split(separator: string | RegExp, limit?: number, ctx?: RevealContext): SensitiveString<C>[] {
    return strings.split(this, separator, limit, orAmbient(ctx)) as SensitiveString<C>[];
  }

  /**
   * Function form, for a class from `createSensitive()`: `replace(value, searchValue, replaceValue, ctx)`, from lite's `/strings`.
   *
   * Replace the first matching string or the matches selected by a regular expression.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * Replacement callbacks are intentionally unsupported because they receive raw
   * matched content.
   *
   * @param searchValue - String or regular expression to replace.
   * @param replaceValue - String replacement pattern.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  replace(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return strings.replace(this, searchValue, replaceValue, orAmbient(ctx)) as SensitiveString<C>;
  }

  /**
   * Function form, for a class from `createSensitive()`: `replaceAll(value, searchValue, replaceValue, ctx)`, from lite's `/strings`.
   *
   * Replace every matching string or regular-expression match.
   *
   * This is a partial query and is disabled for credentials by default: whether
   * it matches is an answer about the content.
   *
   * Replacement callbacks are intentionally unsupported because they receive raw
   * matched content.
   *
   * @param searchValue - String or global regular expression to replace.
   * @param replaceValue - String replacement pattern.
   * @param ctx - Reveal context for authorization and auditing; the ambient one when omitted.
   */
  replaceAll(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return strings.replaceAll(
      this,
      searchValue,
      replaceValue,
      orAmbient(ctx)
    ) as SensitiveString<C>;
  }
}
