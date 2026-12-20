/**
 * The template tags made for `SensitiveString`, `st` and `sensitiveTemplate`,
 * which `@platform-sec/sensitive-string-core/template` exports.
 *
 * Every interpolation is read through the value's own `reveal()`, which on a
 * `SensitiveString` fills a missing context from the ambient store, so the tag
 * needs no fill of its own, and it accepts only values bound to the registry.
 * Only `facade.ts`, `facade-wrap.ts`, `facade-worker.ts`, `context.ts` and
 * `index.ts` may import the ambient store, and this module is not one of them,
 * which `__tests__/ambient-context.test.ts` pins.
 */
import { SensitiveString } from './facade.js';
import {
  templateFor,
  type TemplateBuildOptions,
  type TemplateForOptions,
  type TemplateValue,
} from '@platform-sec/sensitive-string-lite/template';
import { ownOptions } from '@platform-sec/sensitive-string-lite';
import type { RevealContext, SensitivityClass } from '@platform-sec/sensitive-string-lite';
import { registerLibraryFile } from '@platform-sec/sensitive-string-lite/dev-mode';

// These run between the caller and the class, so a stack development mode
// captures drops their frames along with the class's.
registerLibraryFile();

// Template literals

const facadeTag = templateFor(SensitiveString);

// The direct form's tag, built once: building it per call copied its options
// through `ownOptions()` on every interpolated template.
const directTag = facadeTag({ ctx: undefined });

/**
 * Options for the configured form of {@link sensitiveTemplate}.
 */
export interface SensitiveTemplateOptions<K extends SensitivityClass = SensitivityClass> {
  /** Reveal context for the interpolated values. Defaults to the ambient context. */
  ctx?: RevealContext;
  /** Label for the result. No label is inferred from the interpolations. */
  label?: string;
  /** Class for the result. May only tighten the inherited class, never loosen it. */
  klass?: K;
}

/**
 * The tagged-template function returned by the configured form.
 */
export type SensitiveTemplateTag<K extends SensitivityClass = SensitivityClass> = (
  strings: TemplateStringsArray,
  ...values: TemplateValue[]
) => SensitiveString<K>;

/** The facade's template tag: `sensitiveTemplate` and `st`. */
export interface SensitiveTemplate {
  (strings: TemplateStringsArray, ...values: TemplateValue[]): SensitiveString<SensitivityClass>;
  <K extends SensitivityClass = SensitivityClass>(
    options: SensitiveTemplateOptions<K>
  ): SensitiveTemplateTag<K>;
}

/**
 * Build a `SensitiveString` from a template literal.
 *
 * Every interpolated `SensitiveString` is read through `reveal()`, so policy
 * checks and audit hooks run once per value, and the raw values are never
 * exposed to the caller as a plain string. The result inherits the most
 * restrictive interpolated class and retains the state of every value it read.
 *
 * Plain interpolations do not affect the class, but they are part of the
 * protected value: the whole result redacts, message text included. For a log
 * line use an untagged template literal, where `toString()` redacts only the
 * interpolation, or pass the value through `safeLog()` as a structured field.
 *
 * @throws TypeError If an interpolation is not a string, number, boolean, or `SensitiveString`.
 * @throws Error If a policy denies a reveal, or if `klass` would loosen the inherited class.
 *
 * @example
 * ```ts
 * const apiKey = new SensitiveString('sk_live_abc123', 'credential', 'api_key');
 * const userId = new SensitiveString('user_456', 'sensitive', 'user_id');
 *
 * const url = st`https://api.example.com/users/${userId}?key=${apiKey}`;
 * console.log(url.klass); // 'credential'
 * console.log(String(url)); // '[REDACTED:credential]'
 * ```
 *
 * @example
 * ```ts
 * // Configured form: audit context, label, and a tightened class.
 * const url = sensitiveTemplate({
 *   ctx: { name: 'build-api-url', reason: 'constructing external API request' },
 *   label: 'gateway_url',
 *   klass: 'credential',
 * })`https://gateway.example.com/charge?user=${userId}`;
 * ```
 */
// The tag builds under `SensitiveString`, so what it returns is one: the facade's
// own members are on it. It reads each interpolation through its own
// `reveal()`, which on a `SensitiveString` fills a missing context from the
// ambient one, so the direct form and options without `ctx` are the configured
// form with `ctx` left undefined.
export const sensitiveTemplate = ((
  stringsOrOptions: TemplateStringsArray | TemplateBuildOptions,
  ...values: TemplateValue[]
) => {
  if (Array.isArray(stringsOrOptions) && 'raw' in stringsOrOptions) {
    return directTag(stringsOrOptions as TemplateStringsArray, ...values);
  }

  // Anything but an options object is the tag's to refuse, with its message.
  // `ctx` is looked for among the caller's own fields: `in` would find a
  // polluted `Object.prototype.ctx`, and the tag, which copies what it is
  // given, would then refuse options that only left `ctx` out.
  const candidate: unknown = stringsOrOptions;
  if (candidate === null || typeof candidate !== 'object') {
    return facadeTag(candidate as TemplateForOptions);
  }

  const options = ownOptions(candidate);
  return facadeTag(
    ('ctx' in options ? options : { ...options, ctx: undefined }) as TemplateForOptions
  );
}) as SensitiveTemplate;

/**
 * Short alias for {@link sensitiveTemplate}.
 */
export const st: SensitiveTemplate = sensitiveTemplate;
