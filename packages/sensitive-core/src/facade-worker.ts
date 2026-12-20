/**
 * The worker handoff made for `SensitiveString`, which
 * `@platform-sec/sensitive-string-core/worker` exports.
 *
 * `toWorkerPayload()` fills a missing context from the ambient store, for every
 * value it reads, whatever its class. `fromWorkerPayload()` forwards the
 * ambient audit hook when the caller gives none, and `withWorkerPayload()`
 * installs the received context as the ambient one. The forms that require the
 * context are lite's, in `@platform-sec/sensitive-string-lite/worker`.
 */
import { getCurrentRevealContext, withRevealContext } from './context.js';
import { SensitiveString } from './facade.js';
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
import { registerLibraryFile } from '@platform-sec/sensitive-string-lite/dev-mode';

// These run between the caller and the class, so a stack development mode
// captures drops their frames along with the class's.
registerLibraryFile();

/**
 * Values a payload carries by default, as `SensitiveString`s: the defaults of
 * `worker.ts` name the base class, which every class's values are.
 */
export type AnySensitiveValues = Record<string, SensitiveString<SensitivityClass>>;

/**
 * A record of `SensitiveString` values, keyed by the names of `T`: the name
 * 0.6.1's root declared it under, now `SensitiveValues` on `/worker`. The functions here take lite's, whose
 * values are any class's, so a value of another class still type-checks.
 */
export type SensitiveStringValues<T = Record<string, unknown>> = {
  readonly [K in keyof T]: SensitiveString<SensitivityClass>;
};

/** A payload `toWorkerPayload()` returns, defaulting to `SensitiveString` values. */
export type WorkerPayload<T extends SensitiveValues<T> = AnySensitiveValues> = AnyWorkerPayload<T>;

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
