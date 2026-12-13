/**
 * The package root's functions made for `SensitiveString`, and the ones that
 * fill a missing reveal context from the ambient store.
 *
 * Every builder in the package is made for a class (`templateFor()`,
 * `wrapFor()`, `workerFor()`), and every function that takes a context has a
 * form that requires it, in the module that implements it. Those modules never
 * read the ambient context. This is the facade's side: the builders made for
 * `SensitiveString`, under the names the root has always exported, and the
 * functions whose context may be left out, which fill it from the ambient
 * store at the call, as `SensitiveString`'s own members do. This module,
 * `facade.ts` and `context.ts` are the only ones that reach the ambient store,
 * which `__tests__/ambient-context.test.ts` pins.
 *
 * A function here fills the context for every value it reads, whatever the
 * value's class: the caller chose the facade's function. `toWorkerPayload()`
 * and `unwrapSensitiveByPath()` read a value of a class from
 * `createSensitive()` under the ambient context too. The template tag reads
 * each interpolation through the value's own `reveal()`, and only accepts
 * values bound to the registry, so it needs no fill of its own.
 */
import { getCurrentRevealContext, withRevealContext } from './context.js';
import { SensitiveString } from './facade.js';
import {
  templateFor,
  type TemplateBuildOptions,
  type TemplateForOptions,
  type TemplateValue,
} from '@platform-sec/sensitive-string-lite/template';
import type { ClassificationSpec } from '@platform-sec/sensitive-string-lite/classification';
import {
  isSensitiveValue,
  ownOptions,
  SensitiveStringError,
} from '@platform-sec/sensitive-string-lite';
import type { RevealContext, SensitivityClass } from '@platform-sec/sensitive-string-lite';
import {
  toWorkerPayload as sendExplicit,
  workerFor,
  type FromWorkerPayloadOptions,
  type ReceivedWorkerPayload,
  type SensitiveValues,
  type WorkerPayload as AnyWorkerPayload,
  type WorkerPayloadOptions,
} from '@platform-sec/sensitive-string-lite/worker';

/**
 * Values a payload carries by default, as `SensitiveString`s: the defaults of
 * `worker.ts` name the base class, which every class's values are.
 */
export type AnySensitiveValues = Record<string, SensitiveString<SensitivityClass>>;

/**
 * A record of `SensitiveString` values, keyed by the names of `T`: the root's
 * name for it, as 0.6.1 declared it. The functions here take lite's, whose
 * values are any class's, so a value of another class still type-checks.
 */
export type SensitiveStringValues<T = Record<string, unknown>> = {
  readonly [K in keyof T]: SensitiveString<SensitivityClass>;
};

/** A payload `toWorkerPayload()` returns, defaulting to `SensitiveString` values. */
export type WorkerPayload<T extends SensitiveValues<T> = AnySensitiveValues> = AnyWorkerPayload<T>;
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

// Bulk wrapping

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

// Worker thread and child process handoff

const facadeWorker = workerFor(SensitiveString);

/**
 * Build a payload that carries sensitive values across a thread or process
 * boundary with their class, label, and deadline intact.
 *
 * ⚠️ RETURNS RAW VALUES, in the wire format, one per entry. Building the
 * payload is a reveal of each value: it goes through the same gate as
 * `reveal()`, so an expired, revoked, or policy-denied value refuses here, on
 * the sending side, and each value produces one audit record with
 * `operation: 'worker-handoff'`.
 *
 * The checks that do not need the value run first, over every entry: an
 * unshareable constraint, a protected value in `data` or `tags`, and anything
 * the transport would lose. Failing one of those reveals nothing and records
 * nothing.
 *
 * The gate's own refusals cannot be hoisted that way, because deciding them
 * means reading. Values are read in key order, so an expired, revoked or
 * policy-denied value at key *n* leaves the values before it revealed and
 * audited, with the payload discarded. That is `serialize()`'s behaviour in a
 * loop, and it is why the audit record names the key.
 *
 * @param values - The instances to carry, keyed however the receiver expects.
 * @param options - Destination, context, non-sensitive data, and transport.
 * @throws TypeError If `values` is not a plain object of instances.
 * @throws UnshareableConstraintError If a value carries a reveal limit or a custom environment restriction.
 * @throws UnportableDataError If `data` holds a sensitive value, or `data` or the
 *   context's `tags` would not survive the transport.
 * @throws ExpiredSensitiveValueError, RevokedSensitiveValueError, or whatever
 *   the class policy throws, from the gate, exactly as `reveal()` would.
 *
 * @example
 * ```ts
 * const worker = new Worker(workerFile, {
 *   workerData: toWorkerPayload({ token }, { worker: workerFile, data: { batchSize: 100 } }),
 * });
 * ```
 *
 * @remarks
 * Pass the result as an expression, as above, rather than binding it: the
 * sender's copy holds plaintext until it is unreachable. For a long-lived
 * worker, `postMessage` after start keeps that window shorter than
 * `workerData` does, because a message is garbage once its handler returns
 * where `workerData` lives as long as the thread.
 *
 * The receiving thread's heap holds the plaintext once it consumes the
 * payload. `fromWorkerPayload()` deletes the raw values from the payload
 * object, which shortens the accident window; it does not erase a string from
 * memory, which nothing in JavaScript can.
 *
 * A value that crosses leaves this side's revocation reach entirely, which is
 * the part of the boundary most easily read backwards. Instance `revoke()` is
 * per copy; `revokeByLabel()` and `revokeByPattern()` act on module state, and
 * module state is per isolate; a `revocationRegistry` is a function table, so
 * it does not clone, and the receiving side cannot bind one to a rebuilt value
 * because `deserialize()` takes no options. What still reaches the copy is the
 * worker's own label list, matched on the label that crossed, so a worker that
 * must honour revocation keeps one. Revoking before the handoff is not a way
 * round it either: the gate refuses to read a revoked value, so there is no
 * payload. Measured in `__tests__/worker-boundary.test.ts` against a real
 * thread.
 */
export function toWorkerPayload<T extends SensitiveValues<T>>(
  values: T,
  options: WorkerPayloadOptions = {}
): WorkerPayload<T> {
  return sendExplicit(values, {
    ...options,
    context: options.context ?? getCurrentRevealContext() ?? undefined,
  });
}

/**
 * This side's audit hook: the one given, or the ambient one forwarded.
 *
 * Forwarded rather than copied, so the ambient context stays the receiver of
 * its own method. And forwarded rather than left implicit: the returned context
 * is meant to be installed, and installing a context without a hook would
 * replace the ambient one that has it.
 */
function resolveAuditHook(
  given: RevealContext['auditReveal'],
  ambient: RevealContext | null
): RevealContext['auditReveal'] {
  if (given !== undefined) {
    return given;
  }

  if (ambient?.auditReveal === undefined) {
    return undefined;
  }

  return (value, details, context) => ambient.auditReveal?.(value, details, context);
}

/**
 * The options with the ambient context's audit hook forwarded, when the caller
 * gave none and the ambient context has one. The caller's object is handed on
 * as it is otherwise, and never written to.
 */
function withAmbientHook(options: FromWorkerPayloadOptions): FromWorkerPayloadOptions {
  const hook = resolveAuditHook(options.auditReveal, getCurrentRevealContext());

  if (hook === undefined || hook === options.auditReveal) {
    return options;
  }

  return { ...options, auditReveal: hook };
}

/**
 * Rebuild the instances a payload carries, and take the raw values out of it.
 *
 * Validation runs in full before anything is rebuilt, and rebuilding runs in
 * full before the payload is consumed, so a call that throws returns no
 * partial result and, with one exception, leaves the payload intact for a
 * corrected retry. The exception is a value that expired between build and
 * consume: that cannot be fixed by retrying, so the payload is consumed before
 * the throw rather than left holding plaintext for the life of the thread.
 *
 * @param payload - What arrived: `workerData`, a message, or an IPC message.
 * @param options - This side's audit hook, and what to require.
 * @throws MalformedWorkerPayloadError If `payload` is not what `toWorkerPayload()` returns.
 * @throws ConsumedWorkerPayloadError If the payload was consumed already.
 * @throws MissingWorkerValueError If a key in `require` is absent.
 * @throws UnregisteredClassError If a value's class is not registered on this thread.
 * @throws UnauditedWorkerError If the payload is audited and no hook is available here.
 * @throws ExpiredSensitiveValueError If a value expired in transit, naming its key.
 *
 * @example
 * ```ts
 * const { values, context } = fromWorkerPayload<{ token: SensitiveString<'credential'> }>(
 *   workerData,
 *   { auditReveal: (value, details) => log.info('reveal', { klass: value.klass, ...details }) },
 * );
 * withRevealContext(context, () => callApi(values.token.reveal()));
 * ```
 *
 * @remarks
 * The type parameter is a claim about names and classes that the runtime
 * cannot check, as with `deserialize()`. `require` is what makes the names
 * enforceable.
 *
 * After this returns, the payload object holds no raw value and a second call
 * on it throws. A heap snapshot or a debugger still sees the string, which is
 * the same limitation the library has everywhere.
 */
export function fromWorkerPayload<T extends SensitiveValues<T>>(
  payload: unknown,
  options: FromWorkerPayloadOptions = {}
): ReceivedWorkerPayload<T> {
  return facadeWorker.fromWorkerPayload<T>(payload, withAmbientHook(options));
}

/**
 * `fromWorkerPayload()` followed by `withRevealContext()`.
 *
 * The two-call form has a failure mode that is invisible in review:
 * destructure `values`, forget `context`, and every reveal in the worker runs
 * unaudited while the code still reads as if the context were handled. This
 * form cannot express that mistake.
 *
 * Returns whatever `fn` returns, a Promise included, matching
 * `withRevealContext()`.
 *
 * @typeParam T - The values the payload is claimed to carry. Unverifiable at
 *   runtime, as with `deserialize()`; pass `require` to enforce the names.
 * @typeParam R - What `fn` returns. Inferred, and `unknown` when `T` is given
 *   explicitly, for the reason under @remarks.
 *
 * @example Annotate the callback, and both are inferred
 * ```ts
 * await withWorkerPayload(
 *   workerData,
 *   { auditReveal },
 *   ({ token }: { token: SensitiveString<'credential'> }, data) =>
 *     callApi(token.reveal(), data),
 * );
 * ```
 *
 * @example Or name both, when the return type matters and the callback is long
 * ```ts
 * const signatures = withWorkerPayload<SignerValues, string[]>(
 *   workerData,
 *   { auditReveal, require: ['signingKey'] },
 *   ({ signingKey }, data) => sign(signingKey.reveal(), data),
 * );
 * ```
 *
 * @remarks
 * TypeScript has no partial type argument inference: naming `T` alone fills
 * `R` from its default rather than inferring it, so the call still compiles
 * and its result is `unknown`. That is harmless when the result is discarded,
 * which is the common shape in a worker, and the two examples above are the
 * ways to keep it. `fromWorkerPayload()` takes one type parameter and has no
 * such wart, so the two-call form is the other way out.
 */
export function withWorkerPayload<T extends SensitiveValues<T>, R = unknown>(
  payload: unknown,
  options: FromWorkerPayloadOptions,
  fn: (values: T, data: unknown) => R
): R {
  const received = fromWorkerPayload<T>(payload, options);

  return withRevealContext(received.context, () => fn(received.values, received.data));
}

// The brand check for code that takes SensitiveString values and nothing else
// of the library's. The integrations reveal a SensitiveString under the ambient
// context and treat anything else as plain data, so a value of a class from
// createSensitive() or bindSensitive() used to fail their instanceof test and go
// out, or be stored, as its marker or its two public fields with no error.

/**
 * A sensitive value of a class other than `SensitiveString`, handed to code
 * that reveals `SensitiveString` values only.
 */
export class NotSensitiveStringError extends SensitiveStringError {
  override readonly name = 'NotSensitiveStringError';
  override readonly code = 'not-sensitive-string';

  constructor(
    /** Where the value was handed in. */
    readonly operation: string
  ) {
    super(
      `${operation}: a sensitive value of a class other than SensitiveString, such as one ` +
        'from createSensitive() or bindSensitive(), was handed in. This takes SensitiveString ' +
        'values only, and would otherwise have used it as plain data, which stores or sends ' +
        'its redaction marker. Build it as a SensitiveString, or reveal it and pass the string ' +
        'where a string is accepted.'
    );
  }
}

/**
 * Whether `value` is a `SensitiveString`, with every other sensitive value
 * refused rather than answered `false`.
 *
 * Use it where a value that is not a `SensitiveString` is treated as plain
 * data. `false` means the value is not sensitive at all.
 *
 * @param operation - What to name in the refusal, such as the caller's function.
 * @throws NotSensitiveStringError If `value` is a value of another bound class.
 * @throws ForeignCopyError If `value` comes from another copy of the library,
 * or from another evaluation of this one.
 *
 * @example
 * ```ts
 * if (isSensitiveStringValue(value, 'toDriver')) {
 *   return value.reveal(ctx);
 * }
 * ```
 */
export function isSensitiveStringValue(
  value: unknown,
  operation: string
): value is SensitiveString<SensitivityClass> {
  if (value instanceof SensitiveString) {
    return true;
  }

  if (isSensitiveValue(value, operation)) {
    throw new NotSensitiveStringError(operation);
  }

  return false;
}
