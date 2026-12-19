/**
 * Moving a value across a thread or process boundary, and getting it back.
 *
 * `structuredClone` turns a `SensitiveString` into a plain `{ klass, label }`
 * with no value and no methods, and nothing throws at the boundary: the
 * failure surfaces at the first method call, in another thread, in a stack
 * that names neither. The usual fix is `workerData: { token: token.reveal() }`,
 * which works, and which leaves the plaintext in a plain string for the life
 * of the thread with no class, no deadline, and no audit record.
 *
 * `toWorkerPayload()` builds a payload out of the wire format, which is the
 * shape `serialize()` already produces for a socket, so every marker-aware
 * walk in this library redacts it, and `fromWorkerPayload()` rebuilds the
 * instances on the far side. Building the payload is a reveal, authorized as
 * an ordinary `expose` and audited as a `worker-handoff`. The one thing that
 * cannot cross is a function, so the audit hook does not, and the receiving
 * side is required to install its own.
 *
 * Neither function imports `node:worker_threads`. One builds a plain object
 * and the other reads one, so the same pair works over `workerData`,
 * `postMessage`, a `MessagePort`, a `BroadcastChannel`, and, with
 * `transport: 'json'`, `child_process` IPC.
 */
import { SensitiveStringError } from './errors.js';
import { assignOwn, ownedField } from './own-property.js';
import { probeBuiltin, probeEntries, probeProperty, probeTag } from './probe.js';
import { containsSensitive, sensitiveClassesIn } from './redact.js';
import {
  checkHandoff,
  deserializeSealedUnder,
  guardsOf,
  resolveBinding,
  sealedOf,
  Sensitive,
  serializeSensitiveString,
  type BoundClass,
  type PolicySource,
  isSensitiveValue,
} from './sensitive-string.js';
import { UnserializableGuardError } from './guard-kind.js';
import { cellsOf, unshareableBudgetOptions } from './reveal-budget.js';
import { expiresAt, ExpiredSensitiveValueError, isExpired } from './ttl.js';
import type {
  RevealContext,
  SensitiveStringOptions,
  SensitivityClass,
  SerializedSensitiveString,
  WorkerHandoffAuditDetails,
} from './types.js';
import { registerLibraryFile } from './library-files.js';

// These run between the caller and the class, so a stack development mode
// captures drops their frames along with the class's.
registerLibraryFile();

/**
 * The marker a payload carries.
 *
 * Distinct from `__sensitive`: the payload is a container of wire objects, not
 * a wire object, and giving it the same marker would make `redactSerialized`
 * render the whole container as one redaction and hide the structure from
 * anyone debugging a handoff.
 */
const PAYLOAD_MARKER = '__sensitiveWorkerPayload';

/**
 * How a payload will be sent.
 *
 * `'clone'` is structured clone: `workerData`, `postMessage`, a `MessagePort`,
 * and `BroadcastChannel`. `'json'` is `child_process` IPC, whose serializer
 * disagrees with structured clone in both directions: it drops a function
 * where the clone throws, and it turns a `Date` into a string and a `Map` into
 * `{}` where the clone keeps all three. A payload validated for one is not
 * validated for the other.
 */
export type WorkerTransport = 'clone' | 'json';

/**
 * The constraint on what a payload carries: every property an instance.
 *
 * Written over the caller's own keys rather than as an index signature, so an
 * `interface` declaring the shape satisfies it. A `Record<string, ...>` would
 * reject every interface for lacking an index signature, which is the shape
 * a caller most naturally writes.
 */
export type SensitiveValues<T = Record<string, unknown>> = {
  readonly [K in keyof T]: Sensitive<SensitivityClass>;
};

/** The shape a payload defaults to when the caller claims none. */
export type AnySensitiveValues = Record<string, Sensitive<SensitivityClass>>;

/**
 * The part of a reveal context that can cross an isolate boundary.
 *
 * `auditReveal` is a function, and functions do not clone, so it is not here.
 */
export interface PortableRevealContext {
  readonly name: string;
  readonly reason?: string;
  readonly tags?: Record<string, unknown>;
}

/**
 * Options for `toWorkerPayload()`.
 */
export interface WorkerPayloadOptions {
  /**
   * Identifies the destination in the audit record: a file path, a URL, or
   * any stable name.
   *
   * Recorded, never verified. Both sides of the boundary are inside the same
   * trust boundary, so a check would stop no attacker and would break one
   * payload builder feeding a pool of differently named workers.
   */
  worker?: string | URL;

  /**
   * The context to authorize against and to carry. Defaults to the ambient
   * context, whatever the class of the values.
   */
  context?: RevealContext;

  /**
   * Non-sensitive data carried alongside the values, checked against
   * `transport`.
   *
   * A `SensitiveString` anywhere inside it is refused: it would arrive as
   * `{ klass, label }` in silence, and `values` is where it belongs.
   */
  data?: unknown;

  /**
   * How the payload will be sent, which decides how `data` and the context's
   * `tags` are validated. Defaults to `'clone'`.
   *
   * `'json'` rejects everything `'clone'` rejects and more, so a payload built
   * under it is safe for either transport. The one mistake this option cannot
   * catch is the omission: a `Date` in `data` passes the clone check and
   * arrives at a forked child as a string.
   */
  transport?: WorkerTransport;
}

/**
 * The options of `toWorkerPayload()` as `workerFor()`'s side of the package
 * takes them: `context` is required, and `undefined` states that there is none.
 */
export type ExplicitWorkerPayloadOptions = Omit<WorkerPayloadOptions, 'context'> & {
  readonly context: RevealContext | undefined;
};

/** The wire form of each value, under the key it had. */
export type WorkerPayloadValues<T> = { readonly [K in keyof T]: SerializedSensitiveString };

/**
 * What `toWorkerPayload()` returns.
 *
 * ⚠️ Contains RAW (UNREDACTED) values, one per entry of `values`, in the wire
 * format. Pass it to the `Worker` constructor or to `postMessage` as an
 * expression rather than binding it, so the sender's copy is unreachable as
 * soon as it is cloned.
 *
 * Mutable on purpose: `fromWorkerPayload()` deletes the raw values from it and
 * marks it consumed, so that the object the thread shares stops holding
 * plaintext once the instances have been rebuilt.
 */
export interface WorkerPayload<T extends SensitiveValues<T> = AnySensitiveValues> {
  /**
   * The format: 2 when `sealed` lists a value, 1 otherwise. A receiver of a
   * version that predates `sealed` accepts 1 alone, so it refuses a payload
   * holding a sealed value rather than rebuilding it as a string.
   */
  readonly __sensitiveWorkerPayload: 1 | 2;
  readonly values: WorkerPayloadValues<T>;
  readonly context?: PortableRevealContext;
  /** The authorizing context carried an `auditReveal` that could not cross. */
  readonly audited: boolean;
  readonly data?: unknown;
  /**
   * The keys of the values that were sealed on the sending side, which the
   * receiver rebuilds sealed. Absent when none was. A receiving class with no
   * sealing storage refuses the payload rather than hold such a value as a
   * string.
   */
  readonly sealed?: readonly string[];
  /** Set by `fromWorkerPayload()`. Present only on a consumed payload. */
  consumed?: true;
}

/**
 * Options for `fromWorkerPayload()` and `withWorkerPayload()`.
 */
export interface FromWorkerPayloadOptions {
  /**
   * Installed as this side's audit hook.
   *
   * Required when the payload was built under an audited context and no
   * ambient context on this side carries a hook, because the sender's hook
   * was dropped at the boundary and a reveal here would otherwise go
   * unrecorded after the sender asked for it to be recorded. The receiver made
   * by `workerFor()` reads no ambient context, so for it this is the only hook.
   */
  auditReveal?: RevealContext['auditReveal'];

  /**
   * Accept an audited payload with no hook on this side. Off by default.
   *
   * ⚠️ Every reveal in this scope then goes unrecorded even though the sender
   * asked for it to be recorded. The `no-allow-unaudited` ESLint rule reports
   * it, and an inline disable comment is the place for the reason.
   */
  allowUnaudited?: boolean;

  /**
   * Keys that must be present. A missing one throws at the boundary rather
   * than arriving as `undefined` and failing later inside worker code.
   */
  require?: readonly string[];

  /**
   * Leave the raw values in the payload object. Off by default.
   *
   * With it, the payload keeps holding plaintext for as long as it is
   * reachable, which for `workerData` is the life of the thread, and a second
   * `fromWorkerPayload()` on it succeeds. Only for a payload that genuinely
   * has to feed two consumers.
   */
  keepPayload?: boolean;
}

/** What `fromWorkerPayload()` returns. */
export interface ReceivedWorkerPayload<T extends SensitiveValues<T>> {
  /** The rebuilt instances, under the keys they were sent with. */
  readonly values: T;
  /**
   * The carried context with this side's audit hook attached, or a context
   * named `'worker'` carrying the hook when the payload carried none. Always
   * installable, so a caller never branches on `undefined`.
   */
  readonly context: RevealContext;
  /** The non-sensitive `data` the sender attached, untouched. */
  readonly data: unknown;
}

/**
 * Raised when what `fromWorkerPayload()` was handed is not a payload, or holds
 * an entry that is not a serialized sensitive value.
 *
 * The message describes the shape received and never its contents.
 */
export class MalformedWorkerPayloadError extends SensitiveStringError {
  override readonly name = 'MalformedWorkerPayloadError';
  override readonly code = 'malformed-payload';

  constructor(detail: string) {
    super(`Invalid worker payload: ${detail}`);
  }
}

/**
 * Raised when a payload is consumed a second time.
 *
 * The first `fromWorkerPayload()` deleted the raw values, so there is nothing
 * left to rebuild.
 *
 * ⚠️ This is per copy, not per payload. Every transport clones, so a payload
 * the sender posts to two workers arrives twice, whole, and each copy is
 * consumable once; only the copy that was consumed, and anything it is passed
 * on to, refuses. Consumption shortens how long *one thread* holds plaintext.
 * It is not a use-once token, and nothing here makes it one: build a payload
 * per destination, and remember the sender's own object still holds the
 * values until it is unreachable.
 */
export class ConsumedWorkerPayloadError extends SensitiveStringError {
  override readonly name = 'ConsumedWorkerPayloadError';
  override readonly code = 'consumed-payload';

  constructor() {
    super(
      'This worker payload has already been consumed: the first fromWorkerPayload() call ' +
        'deleted its raw values. Build a new payload for a second handoff, or pass ' +
        'keepPayload: true if one payload must feed two consumers.'
    );
  }
}

/**
 * Raised when a key named in `require` is absent from the payload.
 */
export class MissingWorkerValueError extends SensitiveStringError {
  override readonly name = 'MissingWorkerValueError';
  override readonly code = 'missing-value';

  constructor(readonly key: string) {
    super(`Worker payload has no value under the required key '${key}'`);
  }
}

/**
 * Raised when a payload names a sensitivity class this thread has not
 * registered.
 *
 * Policies are per isolate: a class registered with `registerPolicy()` on the
 * main thread does not exist in a worker, and a `redact` function could not be
 * carried in the payload even if functions cloned, since a payload that can
 * install a policy can install one that returns its input. The worker's own
 * bootstrap registers what it needs.
 */
export class UnregisteredClassError extends SensitiveStringError {
  override readonly name = 'UnregisteredClassError';
  override readonly code = 'unregistered-class';

  constructor(
    readonly key: string,
    readonly klass: string,
    registered: readonly string[]
  ) {
    super(
      `Worker payload value '${key}' has sensitivity class '${klass}', which is not registered ` +
        'on this thread. Policies are per-thread: call registerPolicy() in the receiving ' +
        `thread's own bootstrap. Registered here: ${registered.join(', ')}.`
    );
  }
}

/**
 * Raised when a payload built under an audited context is consumed with no
 * audit hook on this side.
 *
 * A refusal rather than a warning. A warning from a worker is a line on the
 * parent's stderr that nothing reads, and the condition it would report is a
 * security control the sender asked for being dropped in silence.
 */
export class UnauditedWorkerError extends SensitiveStringError {
  override readonly name = 'UnauditedWorkerError';
  override readonly code = 'unaudited-worker';

  constructor() {
    super(
      'Worker payload was built under an audited context, and the audit hook cannot cross a ' +
        'thread boundary. Pass auditReveal to fromWorkerPayload(), consume it inside a ' +
        'withRevealContext() that carries one, or pass allowUnaudited: true to accept that ' +
        'reveals in this thread will go unrecorded.'
    );
  }
}

/**
 * Raised when `data` or the context's `tags` would not survive the transport.
 *
 * The message names the path of the offending entry and never its value. A
 * `DataCloneError` from the runtime quotes the source text of a function it
 * could not clone, so that message is discarded rather than wrapped.
 */
export class UnportableDataError extends SensitiveStringError {
  override readonly name = 'UnportableDataError';
  override readonly code = 'unportable-data';

  constructor(
    /** Where in the payload the entry sits, such as `data.batch.onDone`. */
    readonly path: string,
    readonly transport: WorkerTransport,
    detail: string
  ) {
    super(`Worker payload cannot carry ${path} over the '${transport}' transport: ${detail}`);
  }
}

/**
 * Raised when a value carries a constraint no other isolate can share.
 *
 * Two things qualify. A reveal budget is a counter shared by reference between
 * a value and its derivatives; a thread has no reference to share, and the wire
 * format resets counters, so a handoff would hand every worker a fresh budget.
 * A custom environment restriction is a function, which is not data and cannot
 * be cloned into another isolate at all, so a handoff would leave the receiving
 * thread enforcing the declarative half of a restriction and silently not the
 * rest.
 *
 * Both refusals are the rule that a derivative carries its parent's constraint
 * or refuses to exist, applied to a transport.
 *
 * The receiving side raises it too, under `'sealed'`, for a value that was
 * sealed when it was sent and a receiving class that has no sealing storage to
 * rebuild it with: holding it as a string is the one thing its sender chose it
 * not to be.
 */
export class UnshareableConstraintError extends SensitiveStringError {
  override readonly name = 'UnshareableConstraintError';
  override readonly code = 'unshareable-constraint';

  constructor(
    readonly key: string,
    readonly constraints: readonly (keyof SensitiveStringOptions)[]
  ) {
    const limits = constraints.filter(
      (name) => name !== 'restrictions' && name !== 'guards' && name !== 'sealed'
    );
    const carried: string[] = [];

    if (limits.length !== 0) {
      carried.push(
        `${limits.join(' and ')}, a reveal limit that another thread cannot share: a handoff ` +
          'would give the receiving thread a fresh budget'
      );
    }

    if (constraints.includes('restrictions')) {
      carried.push(
        'a custom restriction, which is a function rather than data: a handoff would leave the ' +
          'receiving thread enforcing only the declarative half of it'
      );
    }

    if (constraints.includes('sealed')) {
      carried.push(
        'a value sealed on the sending side, and the receiving class has no sealing storage: a ' +
          'rebuild would hold it as a string'
      );
    }

    if (constraints.includes('guards')) {
      carried.push(
        'a guard whose class has no guard kind for it, or whose kind refuses a handoff: a ' +
          'handoff would give the receiving thread the value without the constraint'
      );
    }

    super(
      `Worker payload value '${key}' carries ${carried.join('; and ')}. The value is refused ` +
        'rather than the constraint silently reset.'
    );
  }
}

/**
 * Describe a value without disclosing it.
 *
 * Only the kind is reported, never any content: what arrives here may be a
 * secret handed to the wrong function.
 */
function describeKind(value: unknown): string {
  if (value === null) {
    return 'null';
  }

  if (Array.isArray(value)) {
    return 'an array';
  }

  if (typeof value !== 'object') {
    return `a ${typeof value}`;
  }

  const tag = probeTag(value).slice(8, -1);
  return tag === 'Object' ? 'an object' : `a ${tag}`;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** The audit field for a destination, from whatever the caller named it with. */
function describeWorker(worker: string | URL | undefined): string | undefined {
  if (worker === undefined) {
    return undefined;
  }

  if (typeof worker === 'string') {
    return worker;
  }

  if (worker instanceof URL) {
    return worker.href;
  }

  throw new TypeError(
    `toWorkerPayload: worker must be a string or a URL, received ${describeKind(worker)}`
  );
}

function requireTransport(transport: unknown): WorkerTransport {
  if (transport === undefined) {
    return 'clone';
  }

  if (transport === 'clone' || transport === 'json') {
    return transport;
  }

  throw new TypeError(
    `toWorkerPayload: transport must be 'clone' or 'json', received ${describeKind(transport)}`
  );
}

/**
 * The entries of `values`, each checked to be an instance.
 *
 * A non-instance is refused by name: it is the value the caller meant to
 * protect, or non-sensitive data that belongs in `options.data`, and either way
 * a payload that silently carried it would be the accident this module exists
 * to prevent.
 */
function requireValues(values: unknown): [string, Sensitive<SensitivityClass>][] {
  if (!isPlainRecord(values)) {
    throw new TypeError(
      'toWorkerPayload: values must be a plain object of SensitiveString instances, received ' +
        describeKind(values)
    );
  }

  const entries: [string, Sensitive<SensitivityClass>][] = [];

  for (const key of Object.keys(values)) {
    const value = values[key];

    if (!isSensitiveValue(value, 'toWorkerPayload')) {
      throw new TypeError(
        `toWorkerPayload: values.${key} is ${describeKind(value)}, not a SensitiveString. ` +
          'Non-sensitive data belongs in options.data.'
      );
    }

    entries.push([key, value]);
  }

  return entries;
}

/** The three fields of a context that can cross, and nothing else. */
function portableContext(context: RevealContext): PortableRevealContext {
  const portable: { name: string; reason?: string; tags?: Record<string, unknown> } = {
    name: context.name,
  };

  if (context.reason !== undefined) {
    portable.reason = context.reason;
  }

  if (context.tags !== undefined) {
    portable.tags = context.tags;
  }

  return portable;
}

/** Where a transport check failed, and why. Never a value. */
interface PortabilityFailure {
  readonly path: string;
  readonly detail: string;
}

function isCloneable(value: unknown): boolean {
  try {
    structuredClone(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * The children of a container, each with the path it will be reported under.
 *
 * Map and Set entries are numbered rather than keyed, because a Map key is a
 * value and could be a secret.
 */
function childrenOf(value: object, path: string): [string, unknown][] {
  // Iteration is the collection's own code, and a Proxy in front of a built-in
  // is free to throw from it. A refusal answers "no children", which leaves
  // the caller reporting the container itself: this runs while building an
  // error message, and an object that will not be read must not replace that
  // message with an exception of its own.
  if (Array.isArray(value)) {
    return (
      probeBuiltin(() =>
        value.map((item, index): [string, unknown] => [`${path}[${index}]`, item])
      ) ?? []
    );
  }

  if (value instanceof Map) {
    return (
      probeBuiltin(() => {
        const children: [string, unknown][] = [];
        let index = 0;

        for (const [key, entry] of value) {
          children.push(
            [`${path}[entry ${index}].key`, key],
            [`${path}[entry ${index}].value`, entry]
          );
          index++;
        }

        return children;
      }) ?? []
    );
  }

  if (value instanceof Set) {
    return (
      probeBuiltin(() =>
        Array.from(value, (entry, index): [string, unknown] => [`${path}[entry ${index}]`, entry])
      ) ?? []
    );
  }

  return (probeEntries(value) ?? []).map(([key, entry]) => [`${path}.${key}`, entry]);
}

/**
 * The path of the entry structured clone refuses, given a value it refuses.
 *
 * Descends into whichever child also refuses, and reports the node whose
 * children all clone, which is the offending leaf: a function, a symbol, or
 * an object the algorithm has no serialization for.
 */
function locateCloneFailure(value: unknown, path: string, seen: Set<object>): PortabilityFailure {
  if (typeof value === 'function') {
    return { path, detail: 'a function cannot be cloned' };
  }

  if (typeof value === 'symbol') {
    return { path, detail: 'a symbol cannot be cloned' };
  }

  if (value !== null && typeof value === 'object' && !seen.has(value)) {
    seen.add(value);

    for (const [childPath, child] of childrenOf(value, path)) {
      if (!isCloneable(child)) {
        return locateCloneFailure(child, childPath, seen);
      }
    }
  }

  return { path, detail: `${describeKind(value)} cannot be cloned` };
}

function findCloneFailure(value: unknown, path: string): PortabilityFailure | undefined {
  return isCloneable(value) ? undefined : locateCloneFailure(value, path, new Set());
}

/**
 * Built-ins JSON does not round-trip, with what each arrives as.
 *
 * Keyed by `Object.prototype.toString` tag, so a `Date` from another realm is
 * still a Date.
 */
const JSON_LOSSY_TAGS: ReadonlyMap<string, string> = new Map([
  ['Date', 'a string'],
  ['RegExp', 'an empty object'],
  ['Map', 'an empty object'],
  ['Set', 'an empty object'],
  ['WeakMap', 'an empty object'],
  ['WeakSet', 'an empty object'],
  ['Error', 'an empty object'],
  ['Promise', 'an empty object'],
  ['ArrayBuffer', 'an empty object'],
  ['DataView', 'an empty object'],
]);

/**
 * The first entry JSON would lose or change, compared structurally against
 * the input rather than by a round trip alone: a round trip succeeds on a
 * `Date` and hands back a string, which is exactly the loss a caller is least
 * likely to notice.
 *
 * Two sets, not one. `onPath` holds the current path from the root and is
 * what detects a cycle, so it has to be unwound on the way back up; `cleared`
 * remembers every node already found lossless and is never unwound. With only
 * the first, a node reachable by several paths is re-walked once per path,
 * which is exponential on a shared subtree: a 24-deep diamond took 16 seconds
 * before `cleared` existed, against under a millisecond after.
 */
function findJsonLoss(
  value: unknown,
  path: string,
  onPath: Set<object>,
  cleared: Set<object>
): PortabilityFailure | undefined {
  switch (typeof value) {
    case 'undefined':
      return { path, detail: 'an undefined value is dropped by JSON' };
    case 'function':
      return { path, detail: 'a function is dropped by JSON' };
    case 'symbol':
      return { path, detail: 'a symbol is dropped by JSON' };
    case 'bigint':
      return { path, detail: 'a BigInt makes JSON.stringify throw' };
    case 'number':
      return Number.isFinite(value)
        ? undefined
        : { path, detail: 'a non-finite number becomes null in JSON' };
    case 'string':
    case 'boolean':
      return undefined;
    case 'object':
      break;
  }

  if (value === null) {
    return undefined;
  }

  if (onPath.has(value)) {
    return { path, detail: 'a circular reference makes JSON.stringify throw' };
  }

  // Already walked, by another path, and found lossless. A DAG is not a cycle.
  if (cleared.has(value)) {
    return undefined;
  }

  onPath.add(value);

  try {
    if (Array.isArray(value)) {
      for (const [childPath, child] of childrenOf(value, path)) {
        const loss = findJsonLoss(child, childPath, onPath, cleared);

        if (loss !== undefined) {
          return loss;
        }
      }

      cleared.add(value);
      return undefined;
    }

    if (ArrayBuffer.isView(value)) {
      return { path, detail: 'a typed array becomes an object of indexed keys in JSON' };
    }

    const tag = probeTag(value).slice(8, -1);
    const arrival = JSON_LOSSY_TAGS.get(tag);

    if (arrival !== undefined) {
      return { path, detail: `a ${tag} arrives as ${arrival} over JSON` };
    }

    // A toJSON rewrites the shape on the way out and nothing rewrites it back.
    // Whether the rewrite is a loss depends on what it returns, and the
    // conservative answer avoids running caller code to find out.
    if (typeof probeProperty(value, 'toJSON') === 'function') {
      return {
        path,
        detail: 'its toJSON() changes its shape in JSON, and the receiver gets the changed shape',
      };
    }

    for (const [childPath, child] of childrenOf(value, path)) {
      const loss = findJsonLoss(child, childPath, onPath, cleared);

      if (loss !== undefined) {
        return loss;
      }
    }

    cleared.add(value);
    return undefined;
  } finally {
    onPath.delete(value);
  }
}

/**
 * Refuse a passthrough that carries a protected value, at any depth.
 *
 * An instance would degrade to `{ klass, label }` in silence, and a wire
 * object would carry the raw value somewhere `fromWorkerPayload` does not
 * clear. `values` is the one place a protected value belongs, and it is the
 * only place consumption reaches.
 */
function requireNoSensitiveValue(value: unknown, path: string, transport: WorkerTransport): void {
  if (!containsSensitive(value)) {
    return;
  }

  const classes = Array.from(sensitiveClassesIn(value));
  const named = classes.length === 0 ? 'in an object that could not be read' : classes.join(', ');

  throw new UnportableDataError(
    path,
    transport,
    `it holds a sensitive value (${named}), which would arrive as { klass, label } with no ` +
      'value, or would carry the raw value past consumption. Put it in values instead.'
  );
}

/**
 * Refuse a value that would not survive the transport, naming where.
 *
 * The runtime's own `DataCloneError` is never consulted for its message, only
 * for its occurrence: that message embeds the source text of a function it
 * could not clone, and a function's body can hold a literal.
 */
function requirePortable(value: unknown, path: string, transport: WorkerTransport): void {
  const failure =
    transport === 'json'
      ? findJsonLoss(value, path, new Set(), new Set())
      : findCloneFailure(value, path);

  if (failure !== undefined) {
    throw new UnportableDataError(failure.path, transport, failure.detail);
  }
}

/**
 * Which of a value's constraints cannot be shared with another isolate, by the
 * names of the options that ask for them, or none for a value that can cross.
 * Two of the package's kinds refuse a handoff for a constraint the handoff has
 * always reported by its options' names: a reveal limit, which another thread
 * cannot share, and a custom restriction. Any other refusal is `'guards'`.
 *
 * Reads nothing through the gate, so asking is not a reveal.
 */
function unshareableConstraints(
  value: Sensitive<SensitivityClass>
): readonly (keyof SensitiveStringOptions)[] {
  try {
    checkHandoff(value);
    return [];
  } catch (error) {
    if (!(error instanceof UnserializableGuardError)) throw error;

    const names: (keyof SensitiveStringOptions)[] = [];
    const named = (kind: string) =>
      (kind === 'budget' || kind === 'environment') && error.refused.includes(kind);

    if (named('budget')) {
      names.push(...unshareableBudgetOptions(cellsOf(guardsOf(value).map(({ guard }) => guard))));
    }

    if (named('environment')) {
      names.push('restrictions');
    }

    if (error.kinds.some((kind) => !named(kind))) {
      names.push('guards');
    }

    return names;
  }
}

/**
 * `toWorkerPayload()` with the context required and never read from the
 * ambient store: pass `undefined` to state that there is none. Core's
 * `toWorkerPayload`, from its `/worker` subpath, is this with a missing context
 * filled from the ambient one, and documents what both do. Values of any class
 * are accepted, since sending builds nothing.
 *
 * Lite's `/worker` entry point exports it; core's `/worker` has the facade's
 * function under this name.
 */
export function toWorkerPayload<T extends SensitiveValues<T>>(
  values: T,
  options: ExplicitWorkerPayloadOptions
): WorkerPayload<T> {
  const entries = requireValues(values);
  const transport = requireTransport(options.transport);
  const worker = describeWorker(options.worker);
  const context = options.context;
  const portable = context === undefined ? undefined : portableContext(context);
  const audited = typeof context?.auditReveal === 'function';

  // Everything that can refuse does so here, ahead of the reads below. A read
  // is a reveal, and a refusal is not: a payload that fails validation has
  // handed nothing out and must not be recorded as if it had.
  for (const [key, value] of entries) {
    const constraints = unshareableConstraints(value);

    if (constraints.length !== 0) {
      throw new UnshareableConstraintError(key, constraints);
    }
  }

  // Both passthroughs get the same two checks. `tags` used to get only the
  // portability one, which let a wire object ride across inside the context
  // and, because consumption only clears `values`, stay in the payload after
  // it had been consumed. A raw value has exactly one place in a payload.
  if (options.data !== undefined) {
    requireNoSensitiveValue(options.data, 'data', transport);
    requirePortable(options.data, 'data', transport);
  }

  if (portable?.tags !== undefined) {
    requireNoSensitiveValue(portable.tags, 'context.tags', transport);
    requirePortable(portable.tags, 'context.tags', transport);
  }

  const serialized: Record<string, SerializedSensitiveString> = {};
  const sealed: string[] = [];

  for (const [key, value] of entries) {
    if (sealedOf(value)) {
      sealed.push(key);
    }
  }

  for (const [key, value] of entries) {
    const details: WorkerHandoffAuditDetails = Object.freeze({
      operation: 'worker-handoff' as const,
      worker,
      key,
      auditHookDropped: audited,
    });

    assignOwn(serialized, key, serializeSensitiveString(value, context, details));
  }

  const payload: {
    __sensitiveWorkerPayload: 1 | 2;
    values: WorkerPayloadValues<T>;
    audited: boolean;
    context?: PortableRevealContext;
    data?: unknown;
    sealed?: readonly string[];
  } = {
    // 2 when a value is sealed, which a receiver that cannot read `sealed`
    // refuses: it would ignore the field and rebuild the value as a string.
    __sensitiveWorkerPayload: sealed.length === 0 ? 1 : 2,
    values: serialized as WorkerPayloadValues<T>,
    audited,
  };

  if (sealed.length !== 0) {
    payload.sealed = sealed;
  }

  if (portable !== undefined) {
    payload.context = portable;
  }

  if (options.data !== undefined) {
    payload.data = options.data;
  }

  return payload;
}

function requirePayload(payload: unknown): Record<string, unknown> {
  if (!isPlainRecord(payload)) {
    throw new MalformedWorkerPayloadError(
      `expected the object toWorkerPayload() returns, received ${describeKind(payload)}`
    );
  }

  if (payload[PAYLOAD_MARKER] !== 1 && payload[PAYLOAD_MARKER] !== 2) {
    throw new MalformedWorkerPayloadError(
      `the object carries no ${PAYLOAD_MARKER} marker. Pass the object toWorkerPayload() ` +
        'returned, not one assembled by hand.'
    );
  }

  return payload;
}

function requireValueRecord(values: unknown): Record<string, unknown> {
  if (!isPlainRecord(values)) {
    throw new MalformedWorkerPayloadError(
      `values must be an object, received ${describeKind(values)}`
    );
  }

  return values;
}

/**
 * The parts of a wire object that decide whether it can be rebuilt here.
 *
 * `deserialize()` checks the rest, and its own errors are wrapped so they name
 * the key. The class check is separate because its failure has its own error
 * and its own instruction.
 */
function requireWireObject(
  entry: unknown,
  key: string,
  policies: PolicySource
): SerializedSensitiveString {
  if (!isPlainRecord(entry)) {
    throw new MalformedWorkerPayloadError(
      `values.${key} is ${describeKind(entry)}, not a serialized sensitive value`
    );
  }

  if (entry['__sensitive'] !== true) {
    throw new MalformedWorkerPayloadError(`values.${key} carries no __sensitive marker`);
  }

  if (typeof entry['value'] !== 'string') {
    throw new MalformedWorkerPayloadError(
      `values.${key} has ${describeKind(entry['value'])} where its string value belongs`
    );
  }

  const klass = entry['klass'];

  if (typeof klass !== 'string') {
    throw new MalformedWorkerPayloadError(
      `values.${key} has ${describeKind(klass)} where its sensitivity class belongs`
    );
  }

  if (!policies.hasPolicy(klass as SensitivityClass)) {
    throw new UnregisteredClassError(key, klass, policies.classes());
  }

  return entry as unknown as SerializedSensitiveString;
}

/**
 * The keys the sender marked sealed: absent, or a list of strings each naming
 * a value. Anything else was assembled or altered by hand, and reading it as
 * "none sealed" would drop the one requirement the field exists to carry.
 */
function requireSealedKeys(sealed: unknown, values: Record<string, unknown>): ReadonlySet<string> {
  if (sealed === undefined) {
    return new Set();
  }

  if (!Array.isArray(sealed)) {
    throw new MalformedWorkerPayloadError(
      `sealed must be a list of keys when present, received ${describeKind(sealed)}`
    );
  }

  const keys = new Set<string>();

  for (const key of sealed as unknown[]) {
    if (typeof key !== 'string' || !Object.hasOwn(values, key)) {
      throw new MalformedWorkerPayloadError('sealed names something that is not a key of values');
    }

    keys.add(key);
  }

  return keys;
}

function requireContext(context: unknown): PortableRevealContext | undefined {
  if (context === undefined) {
    return undefined;
  }

  const name = ownedField(context, 'name');

  if (!isPlainRecord(context) || typeof name !== 'string') {
    throw new MalformedWorkerPayloadError('context must be an object with a string name');
  }

  const reason = ownedField(context, 'reason');
  const tags = ownedField(context, 'tags');

  if (reason !== undefined && typeof reason !== 'string') {
    throw new MalformedWorkerPayloadError('context.reason must be a string when present');
  }

  if (tags !== undefined && !isPlainRecord(tags)) {
    throw new MalformedWorkerPayloadError('context.tags must be an object when present');
  }

  const portable: { name: string; reason?: string; tags?: Record<string, unknown> } = {
    name,
  };

  if (reason !== undefined) {
    portable.reason = reason;
  }

  if (tags !== undefined) {
    portable.tags = tags;
  }

  return portable;
}

/**
 * Delete the raw values from the payload and mark it consumed.
 *
 * Deleting rather than overwriting is deliberate. A sentinel would leave a
 * payload that still deserializes, into an instance that wraps the sentinel
 * and looks valid. The `__sensitive` and `klass` fields stay, so a consumed
 * payload still renders as a redaction under the marker-aware walks.
 *
 * `workerData` is one mutable object shared by every module in the thread, so
 * this deletion is thread-wide *within that thread*: a later
 * `console.log(workerData)` or a crash handler serializing it no longer reads
 * the values. It does not reach back to the sender, whose own object was
 * cloned on the way out, and it does not erase the string from the heap.
 *
 * Every write is best-effort. This is hardening applied after the instances
 * have already been rebuilt, so a frozen payload must not turn a successful
 * consume into a throw that leaves the caller with no values *and* the
 * plaintext still in place, which is strictly worse than either alone.
 * `consumed` reports whether the payload can be relied on to refuse a second
 * call.
 */
function consume(payload: Record<string, unknown>, values: Record<string, unknown>): boolean {
  for (const key of Object.keys(values)) {
    const entry = values[key];

    if (isPlainRecord(entry)) {
      try {
        delete entry['value'];
      } catch {
        // A frozen or sealed entry keeps its value. Nothing else to try: the
        // caller froze it, and the rebuild has already succeeded.
      }
    }
  }

  try {
    payload['consumed'] = true;
    return payload['consumed'] === true;
  } catch {
    return false;
  }
}

function receive<T extends SensitiveValues<T>>(
  cls: BoundClass,
  payload: unknown,
  options: FromWorkerPayloadOptions
): ReceivedWorkerPayload<T> {
  const bound = resolveBinding(cls);
  const container = requirePayload(payload);

  if (container['consumed'] === true) {
    throw new ConsumedWorkerPayloadError();
  }

  const values = requireValueRecord(container['values']);

  for (const key of options.require ?? []) {
    if (!Object.hasOwn(values, key)) {
      throw new MissingWorkerValueError(key);
    }
  }

  const entries: [string, SerializedSensitiveString][] = Object.keys(values).map((key) => [
    key,
    requireWireObject(values[key], key, bound.binding),
  ]);

  // The hook given and no other. Core's `fromWorkerPayload` (its `/worker`
  // subpath) fills it from the ambient context's before calling here; one made by
  // `workerFor()` reads no ambient context, so its caller passes the hook.
  const hook = options.auditReveal;

  // toWorkerPayload() always writes a boolean. Anything else is a payload
  // assembled or altered by hand, and reading it as "not audited" would drop
  // the one requirement the flag exists to carry.
  if (container['audited'] !== true && container['audited'] !== false) {
    throw new MalformedWorkerPayloadError(
      `audited must be true or false, received ${describeKind(container['audited'])}`
    );
  }

  if (
    container['audited'] === true &&
    hook === undefined &&
    ownedField(options, 'allowUnaudited') !== true
  ) {
    throw new UnauditedWorkerError();
  }

  const carried = requireContext(ownedField(container, 'context'));
  const sealed = requireSealedKeys(ownedField(container, 'sealed'), values);

  // Format 2 exists to say a value is sealed. One that lists none had the list
  // taken out on the way, and rebuilding it would unseal what the sender sealed.
  if (container[PAYLOAD_MARKER] === 2 && sealed.size === 0) {
    throw new MalformedWorkerPayloadError(
      `${PAYLOAD_MARKER} is 2, which a payload is marked only when sealed lists a value, and ` +
        'sealed lists none'
    );
  }

  // Refused before anything is rebuilt, and the payload consumed as for an
  // expired value: the sender decided the value is not to live as a string,
  // so a payload this side cannot honour that for stops holding one.
  if (sealed.size !== 0 && bound.binding.storage === undefined) {
    if (options.keepPayload !== true) {
      consume(container, values);
    }

    throw new UnshareableConstraintError([...sealed][0]!, ['sealed']);
  }

  const rebuilt: Record<string, Sensitive<SensitivityClass>> = {};

  for (const [key, wire] of entries) {
    let value: Sensitive<SensitivityClass>;

    try {
      value = sealed.has(key)
        ? deserializeSealedUnder(bound.cls, wire)
        : deserializeUnder(bound.cls, wire);
    } catch (error) {
      // `deserialize()` describes the field, never the value, so its message
      // is safe to carry; what it lacks is the key.
      throw new MalformedWorkerPayloadError(
        `values.${key}: ${error instanceof Error ? error.message : 'could not be deserialized'}`
      );
    }

    // A value with milliseconds left when the payload was built can be dead
    // by the time a thread has started. Refused here, where the cause is
    // visible, rather than handed back to throw from inside application code.
    if (isExpired(value)) {
      const deadline = expiresAt(value) ?? new Date(NaN);

      if (options.keepPayload !== true) {
        consume(container, values);
      }

      throw new ExpiredSensitiveValueError(deadline, new Date(), value.label, key);
    }

    assignOwn(rebuilt, key, value);
  }

  if (options.keepPayload !== true) {
    consume(container, values);
  }

  const context: RevealContext = { ...(carried ?? { name: 'worker' }) };

  if (hook !== undefined) {
    context.auditReveal = hook;
  }

  return { values: rebuilt as T, context, data: container['data'] };
}

/**
 * Rebuild one value under a bound class. Every bound class inherits the base's
 * `deserialize`, which builds under the class it is called on.
 */
function deserializeUnder(
  cls: BoundClass,
  wire: SerializedSensitiveString
): Sensitive<SensitivityClass> {
  return (cls as unknown as typeof Sensitive).deserialize(wire);
}

/** The receiving functions made for a class by `workerFor()`. */
export interface WorkerFor {
  readonly fromWorkerPayload: <T extends SensitiveValues<T>>(
    payload: unknown,
    options?: FromWorkerPayloadOptions
  ) => ReceivedWorkerPayload<T>;
}

/**
 * The receiving side made for a class: every value is rebuilt under `cls`, and
 * a class `cls`'s policies do not know is refused. Core's `fromWorkerPayload`,
 * from its `/worker` subpath, is the one made for `SensitiveString`. Sending
 * builds nothing, so `toWorkerPayload` needs no class.
 *
 * Made for a class, `fromWorkerPayload` reads no ambient context: its audit
 * hook is the `auditReveal` option and nothing else, so an audited payload with
 * no hook given is refused unless `allowUnaudited` is set, and the context it
 * returns is for the caller to pass to each read. There is no
 * `withWorkerPayload` here, because installing that context as the ambient one
 * would reach no value of a class from `createSensitive()`: those read only the
 * context they are given.
 */
export function workerFor(cls: BoundClass): WorkerFor {
  const bound = resolveBinding(cls).cls;

  return Object.freeze({
    fromWorkerPayload: <T extends SensitiveValues<T>>(
      payload: unknown,
      options: FromWorkerPayloadOptions = {}
    ): ReceivedWorkerPayload<T> => receive<T>(bound, payload, options),
  });
}
