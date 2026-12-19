/**
 * The bulk wrapping functions made for `SensitiveString`, which
 * `@platform-sec/sensitive-string-core/wrap` exports.
 *
 * `wrapSensitiveByPath()` and `wrapSensitiveByClassification()` build
 * `SensitiveString` values; `unwrapSensitiveByPath()` fills a missing context
 * from the ambient store, for every value it reads, whatever its class: the
 * caller chose the facade's function. The form that requires the context is
 * lite's, in `@platform-sec/sensitive-string-lite/wrap`.
 */
import { getCurrentRevealContext } from './context.js';
import { SensitiveString } from './facade.js';
import type { ClassificationSpec } from '@platform-sec/sensitive-string-lite/classification';
import type { RevealContext } from '@platform-sec/sensitive-string-lite';
import {
  unwrapSensitiveByPath as unwrapExplicit,
  wrapFor,
  type ClassifiedWrapOptions,
  type SensitiveFieldConfig,
} from '@platform-sec/sensitive-string-lite/wrap';
import { registerLibraryFile } from '@platform-sec/sensitive-string-lite/dev-mode';

// These run between the caller and the class, so a stack development mode
// captures drops their frames along with the class's.
registerLibraryFile();

const facadeWrap = wrapFor(SensitiveString);

/**
 * Wrap sensitive fields in an object by path, converting string values
 * to SensitiveString instances.
 *
 * This is the primary utility for protecting sensitive data at boundary layers
 * (e.g., when receiving webhook payloads from payment providers).
 *
 * @typeParam T - The type of the input object
 * @param obj - The object containing sensitive data
 * @param config - Mapping of dot-notation paths to class or class-and-label configuration
 * @returns A deep clone of the object with specified fields wrapped as SensitiveString
 * @throws TypeError If an entry is missing, is not a class name or an object,
 *   or holds a key other than `klass`, `label` and `options`, before anything
 *   is wrapped. `{ klass, ttl }` for `{ klass, options: { ttl } }` is the case
 *   this catches.
 *
 * @remarks
 * - Wraps a string at a declared path, and every string element of an array
 *   at one, through nested arrays; a list of connection strings declared once
 *   becomes a list of wrapped connection strings. Until 2026-09-19 an array
 *   was skipped, silently, and the corpus study found the two report
 *   functions vouching for the config that skipped it.
 * - Any other value at a declared path, an object, a number, `null`, is left
 *   as it is, and `validateSensitiveFieldConfig` reports it as unwrappable
 * - Non-existent paths are silently ignored
 * - Already-wrapped SensitiveString values are preserved
 * - The original object is not mutated
 *
 * @example
 * ```ts
 * const PSP_SENSITIVE_FIELDS = {
 *   'additionalData.hmacSignature': 'credential',
 *   'additionalData.cardSummary': 'sensitive',
 *   'additionalData.cardBin': 'sensitive',
 *   'additionalData.shopperIP': 'sensitive',
 *   'reason': 'sensitive',
 * } as const;
 *
 * const rawWebhook = JSON.parse(body);
 * const safeWebhook = wrapSensitiveByPath(rawWebhook, PSP_SENSITIVE_FIELDS);
 *
 * console.log(safeWebhook.additionalData.cardSummary);
 * // SensitiveString<sensitive> { [REDACTED:sensitive] }
 * ```
 */
export function wrapSensitiveByPath<T extends object>(obj: T, config: SensitiveFieldConfig): T {
  return facadeWrap.wrapSensitiveByPath(obj, config);
}

/**
 * Wrap every string leaf of an object that a classification spec says is
 * sensitive, including the ones whose keys nobody could enumerate in advance.
 *
 * `wrapSensitiveByPath` takes a list of the paths that are sensitive, which is
 * the right entry when the payload's shape is known: a webhook from a named
 * provider. It is the wrong entry for a bag whose keys the caller does not
 * choose, which is a header bag, a `.env` file, the return value of a plugin
 * loaded at run time, or a per-provider credential object whose keys are data.
 * A path list over such a bag is a denylist turned inside out, and it fails
 * the way every denylist in this library's adoption corpus failed: a key the
 * list does not name arrives unwrapped, silently, in the unsafe direction.
 *
 * This entry inverts the default. A spec with a `fallback` wraps every string
 * leaf the spec does not classify `'plain'`, so the list the caller maintains
 * is the short one, of what may stay readable, and a key nobody anticipated is
 * wrapped rather than missed. A spec with no `fallback` classifies by name
 * pattern alone, which is what a credential object with sixty provider shapes
 * needs: one rule set instead of sixty lists. Precedence is `fields`, then
 * `rules` in order, then `fallback`, as `compileClassification` documents.
 *
 * What it wraps and what it leaves:
 *
 * - Strings only. A number, a boolean and `null` keep their type whatever the
 *   spec says, because `port: 5432` is not a secret and a wrapped one would
 *   break `config.port === 5432` in a way that reads as a configuration bug.
 *   `checkClassifiedFieldsWrapped` reports nothing about them either.
 * - Every element of an array of strings, each classified under the array's
 *   own name, so a list of connection strings is a list of wrapped
 *   connection strings, as `wrapSensitiveByPath` does at a declared path.
 * - An already wrapped value is kept as it is, and not descended into.
 * - A `Date` is copied, not descended into.
 * - The input is deep-cloned first, as `wrapSensitiveByPath` does, and the
 *   clone keeps an own `__proto__` key as the inert data property it was.
 * - A `fields` entry written as a bare key matches that key at any depth,
 *   which is the alias rule `compileClassification` documents, so under a
 *   `fallback` a bare `password: 'plain'` leaves every `password` readable.
 *   Write the dot path to mean one of them.
 *
 * Reveal on the way out with `unwrapSensitiveByPath` and a list of the paths
 * that may leave, which is the allowlist this entry pairs with, or with each
 * value's own `reveal()`.
 *
 * @typeParam T - The type of the input object
 * @param obj - A parsed, JSON-shaped object. Not a string, and not a `Map`.
 * @param spec - Which keys become which class
 * @param options - A label and construction options for every wrapped leaf
 * @returns A deep clone with every classified string leaf wrapped
 * @throws TypeError If the spec holds a key other than `fields`, `rules` and
 *   `fallback`, a rule one other than `pattern` and `klass`, or `options` one
 *   other than `label` and `options`, before anything is wrapped.
 * @throws TypeError For a payload nested more than 64 levels deep, or a
 *   string leaf whose dot path, indices included, is longer than 256
 *   characters. Each leaf is classified against its whole path, so the walk
 *   would otherwise cost the square of the payload's size. A rule runs once
 *   per leaf, so a rule like `/secret.*key/i`, quadratic in its input, costs
 *   that per leaf: anchor it or match a literal.
 *
 * @example
 * ```ts
 * // A header bag: keep one header readable, wrap the rest.
 * const headers = wrapSensitiveByClassification(req.headers, {
 *   fields: { referer: 'plain', host: 'plain' },
 *   fallback: 'sensitive',
 * });
 *
 * // A plugin's return value: every string it hands back is a credential.
 * const creds = wrapSensitiveByClassification(await plugin.getCredentials(), {
 *   fallback: 'credential',
 * });
 *
 * // A provider credential object with keys nobody enumerates: classify by name.
 * const provider = wrapSensitiveByClassification(config, {
 *   rules: [
 *     { pattern: /secret|token|password|key$/i, klass: 'credential' },
 *     { pattern: /email|phone/i, klass: 'sensitive' },
 *   ],
 * });
 * ```
 */
export function wrapSensitiveByClassification<T extends object>(
  obj: T,
  spec: ClassificationSpec,
  options: ClassifiedWrapOptions = {}
): T {
  return facadeWrap.wrapSensitiveByClassification(obj, spec, options);
}

/**
 * Unwrap sensitive fields in an object by path, converting SensitiveString
 * instances back to raw strings.
 *
 * This is useful when you need to serialize data for external transmission
 * or when interfacing with APIs that don't understand SensitiveString.
 *
 * @typeParam T - The type of the input object
 * @param obj - The object containing SensitiveString instances
 * @param config - Mapping of dot-notation paths (same as used for wrapping)
 * @param ctx - Optional reveal context for auditing
 * @returns A deep clone of the object with specified SensitiveString fields unwrapped
 *
 * @remarks
 * - Audits each unwrap operation if a RevealContext is active, once per
 *   instance, so an array of five reveals five times
 * - An array at a declared path has every instance in it unwrapped
 * - Non-existent paths are silently ignored
 * - Regular string values are preserved as-is
 * - The original object is not mutated
 *
 * @example
 * ```ts
 * // When you need to forward data to another service
 * const rawPayload = unwrapSensitiveByPath(
 *   safeWebhook,
 *   PSP_SENSITIVE_FIELDS,
 *   { name: 'forward-to-processor', reason: 'payment processing' }
 * );
 * ```
 */
export function unwrapSensitiveByPath<T extends object>(
  obj: T,
  config: SensitiveFieldConfig,
  ctx?: RevealContext
): T {
  return unwrapExplicit(obj, config, ctx ?? getCurrentRevealContext() ?? undefined);
}
