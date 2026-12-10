/**
 * `SensitiveString`: the class core exports, and the only one most code names.
 *
 * It is the lean base class `Sensitive` bound to the process-wide policy
 * registry, with every gated member's context made optional again. The base
 * requires the context on every member that runs the gate, so code written
 * against it states the missing context where review sees it; this class keeps
 * today's signatures for the code already written against them. Until the
 * ambient context moves here from the base, each override only passes the
 * argument on.
 *
 * Bound in its own static block rather than by a call beside it, so the binding
 * is part of the class definition: importing the class is importing the binding,
 * and no bundler can drop one without the other. Values the package builds from
 * a `SensitiveString`, derivatives and rebuilt copies alike, are built under this
 * class with the base constructor alone, so they are instances of it and a
 * user's subclass constructor never runs for them.
 */

import { registerLibraryFile } from './dev-mode.js';
import { REGISTRY_POLICIES, Sensitive, bindClass } from './sensitive-string.js';
import type {
  HashAlgorithm,
  HashOptions,
  HmacOptions,
  MaskOptions,
  RevealContext,
  SensitiveStringOptions,
  SensitivityClass,
  SerializedSensitiveString,
} from './types.js';

// Every override here runs the base's member, so a stack development mode
// captures would otherwise name this file instead of the caller.
registerLibraryFile();

export class SensitiveString<C extends SensitivityClass = SensitivityClass> extends Sensitive<C> {
  static {
    bindClass(this, REGISTRY_POLICIES);
  }

  static override deserialize<C extends SensitivityClass>(serialized: unknown): SensitiveString<C> {
    return super.deserialize<C>(serialized);
  }

  static override fromBuffer<C extends SensitivityClass>(
    bytes: Buffer,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): SensitiveString<C> {
    return super.fromBuffer<C>(bytes, klass, label, options);
  }

  static override fromOptional<C extends SensitivityClass>(
    value: string | null | undefined,
    klass: C,
    label?: string,
    options?: SensitiveStringOptions
  ): SensitiveString<C> | null {
    return super.fromOptional<C>(value, klass, label, options);
  }

  override reveal(ctx?: RevealContext): string {
    return super.reveal(ctx);
  }

  override revealBytes(ctx?: RevealContext): Buffer {
    return super.revealBytes(ctx);
  }

  override serialize(ctx?: RevealContext): SerializedSensitiveString {
    return super.serialize(ctx);
  }

  override equals(other: string | Sensitive<SensitivityClass>, ctx?: RevealContext): boolean {
    return super.equals(other, ctx);
  }

  override mask(options: MaskOptions = {}, ctx?: RevealContext): string {
    return super.mask(options, ctx);
  }

  override hash(
    algorithm: HashAlgorithm,
    options: HashOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return super.hash(algorithm, options, ctx);
  }

  override hmac(
    algorithm: HashAlgorithm,
    key: string | Uint8Array | Sensitive<SensitivityClass>,
    options: HmacOptions = {},
    ctx?: RevealContext
  ): SensitiveString<'credential'> {
    return super.hmac(algorithm, key, options, ctx);
  }

  override concat<D extends SensitivityClass>(
    other: string | Sensitive<D>,
    ctx?: RevealContext
  ): SensitiveString<SensitivityClass> {
    return super.concat<D>(other, ctx);
  }

  override map(fn: (value: string) => string, ctx?: RevealContext): SensitiveString<C> {
    return super.map(fn, ctx);
  }

  override reclassify<D extends SensitivityClass>(
    newKlass: D,
    newLabel?: string,
    ctx?: RevealContext
  ): SensitiveString<D> {
    return super.reclassify<D>(newKlass, newLabel, ctx);
  }

  override substring(start: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return super.substring(start, end, ctx);
  }

  override slice(start?: number, end?: number, ctx?: RevealContext): SensitiveString<C> {
    return super.slice(start, end, ctx);
  }

  override trim(ctx?: RevealContext): SensitiveString<C> {
    return super.trim(ctx);
  }

  override trimStart(ctx?: RevealContext): SensitiveString<C> {
    return super.trimStart(ctx);
  }

  override trimEnd(ctx?: RevealContext): SensitiveString<C> {
    return super.trimEnd(ctx);
  }

  override toLowerCase(ctx?: RevealContext): SensitiveString<C> {
    return super.toLowerCase(ctx);
  }

  override toUpperCase(ctx?: RevealContext): SensitiveString<C> {
    return super.toUpperCase(ctx);
  }

  override padStart(
    targetLength: number,
    padString?: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.padStart(targetLength, padString, ctx);
  }

  override padEnd(
    targetLength: number,
    padString?: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.padEnd(targetLength, padString, ctx);
  }

  override charAt(index: number, ctx?: RevealContext): SensitiveString<C> {
    return super.charAt(index, ctx);
  }

  override at(index: number, ctx?: RevealContext): SensitiveString<C> | undefined {
    return super.at(index, ctx);
  }

  override startsWith(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return super.startsWith(searchString, position, ctx);
  }

  override endsWith(searchString: string, endPosition?: number, ctx?: RevealContext): boolean {
    return super.endsWith(searchString, endPosition, ctx);
  }

  override includes(searchString: string, position?: number, ctx?: RevealContext): boolean {
    return super.includes(searchString, position, ctx);
  }

  override indexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return super.indexOf(searchString, position, ctx);
  }

  override lastIndexOf(searchString: string, position?: number, ctx?: RevealContext): number {
    return super.lastIndexOf(searchString, position, ctx);
  }

  override test(pattern: RegExp, ctx?: RevealContext): boolean {
    return super.test(pattern, ctx);
  }

  override search(pattern: RegExp, ctx?: RevealContext): number {
    return super.search(pattern, ctx);
  }

  override match(pattern: RegExp, ctx?: RevealContext): SensitiveString<C>[] | null {
    return super.match(pattern, ctx);
  }

  override matchGroups(
    pattern: RegExp,
    ctx?: RevealContext
  ): Record<string, SensitiveString<C>> | null {
    return super.matchGroups(pattern, ctx);
  }

  override matchAll(pattern: RegExp, ctx?: RevealContext): IterableIterator<SensitiveString<C>[]> {
    return super.matchAll(pattern, ctx) as IterableIterator<SensitiveString<C>[]>;
  }

  override split(
    separator: string | RegExp,
    limit?: number,
    ctx?: RevealContext
  ): SensitiveString<C>[] {
    return super.split(separator, limit, ctx);
  }

  override replace(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.replace(searchValue, replaceValue, ctx);
  }

  override replaceAll(
    searchValue: string | RegExp,
    replaceValue: string,
    ctx?: RevealContext
  ): SensitiveString<C> {
    return super.replaceAll(searchValue, replaceValue, ctx);
  }
}
