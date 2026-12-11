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
 * the root functions made for this class (`facade-functions.ts`) are the only
 * readers of the ambient store.
 *
 * Bound in its own static block rather than by a call beside it, so the binding
 * is part of the class definition: importing the class is importing the binding,
 * and no bundler can drop one without the other. Values the package builds from
 * a `SensitiveString`, derivatives and rebuilt copies alike, are built under this
 * class with the base constructor alone, so they are instances of it and a
 * user's subclass constructor never runs for them.
 */

import { getCurrentRevealContext } from './context.js';
import { registerLibraryFile } from './dev-mode.js';
import { REGISTRY_POLICIES, Sensitive, bindClass } from './sensitive-string.js';
import { isExhausted, revealsRemaining } from './reveal-budget.js';
import { isRevoked, revocationReason, revoke, revokedAt } from './revocation.js';
import { expiresAt, isExpired, isRenewable, renew, renewalCount, ttlRemaining } from './ttl.js';
import type {
  HashAlgorithm,
  HashOptions,
  HmacOptions,
  MaskOptions,
  RenewalOptions,
  RevealContext,
  SensitiveStringOptions,
  SensitivityClass,
  SerializedSensitiveString,
} from './types.js';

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

export class SensitiveString<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
  static {
    bindClass(this, REGISTRY_POLICIES);
  }

  /**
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
   * Whether the deadline has passed. A value is not usable at its own deadline.
   *
   * The first detection fires the `onExpire` callback of every expired source.
   */
  isExpired(): boolean {
    return isExpired(this);
  }

  /**
   * Milliseconds until the deadline, `-1` once it has passed, or `undefined`
   * when this value does not expire.
   */
  ttlRemaining(): number | undefined {
    return ttlRemaining(this);
  }

  /**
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
   * How many times this value has extended the deadline it owns.
   *
   * A derived value owns no deadline and reports `0`, however often the value
   * it came from has been renewed.
   */
  get renewalCount(): number {
    return renewalCount(this);
  }

  /**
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
    return super.fromBuffer<C>(bytes, klass, label, options) as SensitiveString<C>;
  }

  static override fromOptional<C extends SensitivityClass>(
    value: string | null | undefined,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): SensitiveString<C> | null {
    return super.fromOptional<C>(value, klass, label, options) as SensitiveString<C> | null;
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

  override mask(options: MaskOptions = {}, ctx?: RevealContext): string {
    return super.mask(options, orAmbient(ctx));
  }

  override hash(
    algorithm: HashAlgorithm,
    options: HashOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return super.hash(algorithm, options, orAmbient(ctx)) as SensitiveString<'credential'>;
  }

  override hmac(
    algorithm: HashAlgorithm,
    key: string | Uint8Array | Sensitive<SensitivityClass>,
    options: HmacOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return super.hmac(algorithm, key, options, orAmbient(ctx)) as SensitiveString<'credential'>;
  }

  override concat<D extends SensitivityClass>(
    other: string | Sensitive<D>,
    ctx?: RevealContext
  ): SensitiveString<SensitivityClass> {
    return super.concat<D>(other, orAmbient(ctx)) as SensitiveString<SensitivityClass>;
  }

  override map(fn: (value: string) => string, ctx?: RevealContext): SensitiveString<C> {
    return super.map(fn, orAmbient(ctx)) as SensitiveString<C>;
  }

  override reclassify<D extends SensitivityClass>(
    newKlass: D,
    newLabel?: string,
    ctx?: RevealContext
  ): SensitiveString<D> {
    return super.reclassify<D>(newKlass, newLabel, orAmbient(ctx)) as SensitiveString<D>;
  }

  override substring(start: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return super.substring(start, end, orAmbient(ctx)) as SensitiveString<C>;
  }

  override slice(start?: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return super.slice(start, end, orAmbient(ctx)) as SensitiveString<C>;
  }

  override trim(ctx?: RevealContext): SensitiveString<C> {
    return super.trim(orAmbient(ctx)) as SensitiveString<C>;
  }

  override trimStart(ctx?: RevealContext): SensitiveString<C> {
    return super.trimStart(orAmbient(ctx)) as SensitiveString<C>;
  }

  override trimEnd(ctx?: RevealContext): SensitiveString<C> {
    return super.trimEnd(orAmbient(ctx)) as SensitiveString<C>;
  }

  override toLowerCase(ctx?: RevealContext): SensitiveString<C> {
    return super.toLowerCase(orAmbient(ctx)) as SensitiveString<C>;
  }

  override toUpperCase(ctx?: RevealContext): SensitiveString<C> {
    return super.toUpperCase(orAmbient(ctx)) as SensitiveString<C>;
  }

  override padStart(
    targetLength: number,
    padString?: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.padStart(targetLength, padString, orAmbient(ctx)) as SensitiveString<C>;
  }

  override padEnd(
    targetLength: number,
    padString?: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.padEnd(targetLength, padString, orAmbient(ctx)) as SensitiveString<C>;
  }

  override charAt(index: number, ctx?: RevealContext): SensitiveString<C> {
    return super.charAt(index, orAmbient(ctx)) as SensitiveString<C>;
  }

  override at(index: number, ctx?: RevealContext): SensitiveString<C> | undefined {
    return super.at(index, orAmbient(ctx)) as SensitiveString<C> | undefined;
  }

  override startsWith(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return super.startsWith(searchString, position, orAmbient(ctx));
  }

  override endsWith(searchString: string, endPosition?: number, ctx?: RevealContext): boolean {
    return super.endsWith(searchString, endPosition, orAmbient(ctx));
  }

  override includes(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return super.includes(searchString, position, orAmbient(ctx));
  }

  override indexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return super.indexOf(searchString, position, orAmbient(ctx));
  }

  override lastIndexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return super.lastIndexOf(searchString, position, orAmbient(ctx));
  }

  override test(pattern: RegExp, ctx?: RevealContext): boolean {
    return super.test(pattern, orAmbient(ctx));
  }

  override search(pattern: RegExp, ctx?: RevealContext): number {
    return super.search(pattern, orAmbient(ctx));
  }

  override match(pattern: RegExp, ctx?: RevealContext): SensitiveString<C>[] | null {
    return super.match(pattern, orAmbient(ctx)) as SensitiveString<C>[] | null;
  }

  override matchGroups(
    pattern: RegExp,
    ctx?: RevealContext
  ): Record<string, SensitiveString<C>> | null {
    return super.matchGroups(pattern, orAmbient(ctx)) as Record<string, SensitiveString<C>> | null;
  }

  override matchAll(pattern: RegExp, ctx?: RevealContext): IterableIterator<SensitiveString<C>[]> {
    return super.matchAll(pattern, orAmbient(ctx)) as IterableIterator<SensitiveString<C>[]>;
  }

  override split(
    separator: string | RegExp,
    limit?: number,
    ctx?: RevealContext
  ): SensitiveString<C>[] {
    return super.split(separator, limit, orAmbient(ctx)) as SensitiveString<C>[];
  }

  override replace(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.replace(searchValue, replaceValue, orAmbient(ctx)) as SensitiveString<C>;
  }

  override replaceAll(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.replaceAll(searchValue, replaceValue, orAmbient(ctx)) as SensitiveString<C>;
  }
}
