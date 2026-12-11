import type { RevealContext, SensitivityClass } from './types.js';
import { SENSITIVITY_PRECEDENCE } from './types.js';
import {
  deriveSensitiveString,
  requireOneBinding,
  resolveBinding,
  Sensitive,
  type BoundClass,
  type PolicySource,
} from './sensitive-string.js';
import { defaultCombineClasses } from './default-policies.js';

/**
 * `instanceof SensitiveString` narrows to `SensitiveString<any>`, because the
 * class is generic in its sensitivity class and the check says nothing about
 * which one. The predicate names the union instead, so nothing downstream of
 * the narrowing is typed `any`.
 */
function isSensitiveString(value: unknown): value is Sensitive<SensitivityClass> {
  return value instanceof Sensitive;
}

/**
 * A value that may be interpolated into a sensitive template.
 *
 * Everything else, including `null`, `undefined`, `bigint`, `symbol`, functions,
 * and plain objects, is rejected. Coercing them would embed `'undefined'` or
 * `'[object Object]'` in a protected value, and coercing an arbitrary object
 * would hand the template an attacker-controlled `toString()`.
 */
export type TemplateValue = string | number | boolean | Sensitive<SensitivityClass>;

/**
 * What the template needs besides its parts: the context to read the
 * interpolations under, the result's label, and a class to tighten to. The
 * facade's options and `templateFor()`'s both have this shape; they differ in
 * whether the context may be left out.
 */
export interface TemplateBuildOptions<K extends SensitivityClass = SensitivityClass> {
  readonly ctx?: RevealContext | undefined;
  readonly label?: string | undefined;
  readonly klass?: K | undefined;
}

/**
 * Options for a tag made by `templateFor()`.
 */
export interface TemplateForOptions<K extends SensitivityClass = SensitivityClass> {
  /**
   * Reveal context for the interpolated values, required: pass `undefined` to
   * state that there is none. Each value is read through its own `reveal()`
   * under exactly this context; nothing here reads an ambient one.
   */
  ctx: RevealContext | undefined;
  /** Label for the result. No label is inferred from the interpolations. */
  label?: string;
  /** Class for the result. May only tighten the inherited class, never loosen it. */
  klass?: K;
}

/**
 * A template tag made for a class by `templateFor()`. Only the configured form,
 * `tag({ ctx })` followed by the template, because the context is required.
 */
export interface TemplateFor {
  <K extends SensitivityClass = SensitivityClass>(
    options: TemplateForOptions<K>
  ): (strings: TemplateStringsArray, ...values: TemplateValue[]) => Sensitive<K>;
}

/**
 * Describe a rejected value without disclosing it.
 */
function describeType(value: unknown): string {
  return value === null ? 'null' : typeof value;
}

/**
 * Recognized sensitivity classes, so an unrecognized one is named rather than
 * silently compared against the precedence order.
 */
function isSensitivityClass(value: unknown): value is SensitivityClass {
  return (SENSITIVITY_PRECEDENCE as readonly unknown[]).includes(value);
}

/**
 * Values that are safe to coerce with String().
 */
function isCoercible(value: unknown): value is string | number | boolean {
  const type = typeof value;
  return type === 'string' || type === 'number' || type === 'boolean';
}

/**
 * Combine two classes with the rule concat() uses: the accumulated class's
 * policy decides, and the precedence order applies when it has no opinion.
 */
function combine(
  policies: PolicySource,
  accumulated: SensitivityClass,
  next: SensitivityClass
): SensitivityClass {
  return (
    policies.policyFor(accumulated).combineClasses?.(accumulated, next) ??
    defaultCombineClasses(accumulated, next)
  );
}

/**
 * The result of inspecting the template before any value is read.
 */
interface TemplatePlan {
  readonly klass: SensitivityClass;
  readonly sources: readonly Sensitive<SensitivityClass>[];
  readonly parts: readonly string[];
}

/**
 * Validate the template and derive the resulting class without raw-value access.
 *
 * Everything that can be decided from metadata is decided here, so a rejected
 * template never reaches the reveal pass. A type error or a loosened class that
 * surfaced afterwards would leave audited reveals behind for a value that was
 * never built.
 */
function planTemplate(
  policies: PolicySource,
  strings: TemplateStringsArray,
  values: readonly unknown[],
  options: TemplateBuildOptions
): TemplatePlan {
  // A tagged template always supplies one more part than interpolations. A
  // direct call that disagrees would silently drop values from the result.
  if (strings.length !== values.length + 1) {
    throw new TypeError(
      `sensitiveTemplate: expected ${values.length + 1} template parts for ` +
        `${values.length} interpolations, received ${strings.length}`
    );
  }

  const parts = strings.map((part: unknown, index) => {
    // A part has no cooked value when the template contains an escape sequence
    // the engine could not interpret. Treating it as empty would drop authored
    // text from the protected value.
    if (part === undefined) {
      throw new TypeError(
        `sensitiveTemplate: template part at index ${index} has no cooked value, which ` +
          'means the template contains an invalid escape sequence'
      );
    }

    if (typeof part !== 'string') {
      throw new TypeError(
        `sensitiveTemplate: template part at index ${index} is ${describeType(part)}; ` +
          'expected a string'
      );
    }

    return part;
  });

  let klass: SensitivityClass = 'sensitive';
  const sources: Sensitive<SensitivityClass>[] = [];

  values.forEach((value, index) => {
    if (isSensitiveString(value)) {
      klass = combine(policies, klass, value.klass);
      sources.push(value);
      return;
    }

    if (!isCoercible(value)) {
      throw new TypeError(
        `sensitiveTemplate: unsupported interpolation at index ${index} ` +
          `(${describeType(value)}); expected string, number, boolean, or SensitiveString`
      );
    }
  });

  if (options.klass !== undefined) {
    if (!isSensitivityClass(options.klass)) {
      // Naming a string cannot run caller code, so it is quoted. Anything else
      // is described by type: building the message must not invoke a
      // caller-supplied toString().
      // Narrowed to `never` here, since the guard above excluded every member
      // of the declared type. The check exists for a caller arriving from
      // JavaScript or through `any`, so the value is inspected as the unknown
      // it actually is at runtime.
      const raw: unknown = options.klass;
      const received = typeof raw === 'string' ? `'${raw}'` : describeType(raw);

      throw new TypeError(
        `sensitiveTemplate: klass ${received} is not a sensitivity class; expected ` +
          SENSITIVITY_PRECEDENCE.map((name) => `'${name}'`).join(' or ')
      );
    }

    // Precedence order decides this, not the policy hook: a hook must not be
    // able to relax the rule that a class may only be tightened.
    if (defaultCombineClasses(klass, options.klass) !== options.klass) {
      throw new Error(
        `sensitiveTemplate: klass '${options.klass}' is less restrictive than ` +
          `interpolated class '${klass}'; use reclassify() to lower a class`
      );
    }

    klass = options.klass;
  }

  return { klass, sources, parts };
}

/**
 * Plan the template, then reveal and assemble the protected result.
 */
function buildTemplate(
  cls: BoundClass,
  strings: TemplateStringsArray,
  values: readonly unknown[],
  options: TemplateBuildOptions
): Sensitive<SensitivityClass> {
  const { binding } = resolveBinding(cls);
  const plan = planTemplate(binding, strings, values, options);

  // Before any interpolation is revealed: a template whose values were bound by
  // another factory has no policies to combine under, and refusing it after the
  // reveals would have audited and charged reads it never used.
  requireOneBinding(plan.sources, binding);

  const assembled: string[] = [];

  plan.parts.forEach((part, index) => {
    assembled.push(part);

    if (index < values.length) {
      const value = values[index];
      assembled.push(
        // reveal() authorizes and audits the read; a denial throws before the
        // result exists. The value's own member, so a `SensitiveString` fills a
        // missing context from the ambient store and a value of a class from
        // `createSensitive()` is read under exactly the one given.
        value instanceof Sensitive ? value.reveal(options.ctx) : String(value)
      );
    }
  });

  const value = assembled.join('');

  // With no protected interpolations there is nothing to inherit, so the result
  // is a new value rather than a derivative of one.
  return plan.sources.length === 0
    ? (Reflect.construct(
        Sensitive,
        [value, plan.klass, options.label],
        cls
      ) as Sensitive<SensitivityClass>)
    : deriveSensitiveString(value, plan.klass, options.label, plan.sources);
}

/**
 * A template array is the only argument shape the direct form accepts.
 */
function isTemplateStringsArray(value: unknown): value is TemplateStringsArray {
  return Array.isArray(value) && 'raw' in value;
}

/**
 * Make the template tag for a class: a value with no sensitive interpolation is
 * built under `cls`, and its class combination reads `cls`'s policies. A value
 * with one is derived from what it interpolates, under their class.
 *
 * A tagged template cannot take the class as an argument, so the tag is made
 * for one. `sensitiveTemplate` and `st` are the tag made for `SensitiveString`,
 * whose context may be left out.
 *
 * The context is required, so the tag has only its configured form:
 * `templateFor(cls)({ ctx: undefined })` before the template states a missing
 * context where review sees it. The type says so, and so does the tag at
 * runtime, for a caller the type does not reach: the direct form and an options
 * object without `ctx` are refused rather than read under no context.
 *
 * @throws TypeError From the tag, for the direct form or options without `ctx`.
 */
export function templateFor(cls: BoundClass): TemplateFor {
  return tagFor(cls, true) as TemplateFor;
}

/**
 * The tag `sensitiveTemplate` is: both forms, and a context that may be left
 * out, which `SensitiveString` fills when it reads each interpolation.
 *
 * @internal
 */
export function facadeTagFor(cls: BoundClass): unknown {
  return tagFor(cls, false);
}

function tagFor(cls: BoundClass, requireContext: boolean): unknown {
  // The bound class, not a subclass of it, so a subclass constructor never runs
  // for a value the package builds.
  const bound = resolveBinding(cls).cls;

  function tag(
    stringsOrOptions: TemplateStringsArray | TemplateBuildOptions,
    ...values: TemplateValue[]
  ):
    | Sensitive<SensitivityClass>
    | ((strings: TemplateStringsArray, ...values: TemplateValue[]) => Sensitive<SensitivityClass>) {
    if (isTemplateStringsArray(stringsOrOptions)) {
      if (requireContext) {
        throw new TypeError(
          'templateFor(cls): the tag has only its configured form; write ' +
            'templateFor(cls)({ ctx })`...`, with ctx undefined to state that there is none'
        );
      }

      return buildTemplate(bound, stringsOrOptions, values, {});
    }

    // Without this the caller receives a tag function that fails later, inside a
    // template that looks correct at the call site.
    const candidate: unknown = stringsOrOptions;
    if (candidate === null || typeof candidate !== 'object') {
      throw new TypeError(
        'sensitiveTemplate: expected a template literal or an options object, received ' +
          describeType(candidate)
      );
    }

    if (requireContext && !('ctx' in candidate)) {
      throw new TypeError(
        'templateFor(cls): options need ctx, undefined to state that there is none'
      );
    }

    const options = stringsOrOptions;
    return (strings, ...interpolations) => buildTemplate(bound, strings, interpolations, options);
  }

  return tag;
}
