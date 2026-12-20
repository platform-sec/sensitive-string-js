/**
 * `@platform-sec/sensitive-string-core/worker`: the worker thread and child
 * process handoff made for `SensitiveString`, with a missing context filled from
 * the ambient store, and the handoff's refusals.
 */

export { toWorkerPayload, fromWorkerPayload, withWorkerPayload } from '../facade-worker.js';
export type {
  AnySensitiveValues,
  SensitiveStringValues as SensitiveValues,
  WorkerPayload,
} from '../facade-worker.js';
export {
  MalformedWorkerPayloadError,
  ConsumedWorkerPayloadError,
  MissingWorkerValueError,
  UnregisteredClassError,
  UnauditedWorkerError,
  UnportableDataError,
  UnshareableConstraintError,
} from '@platform-sec/sensitive-string-lite/worker';
export type {
  WorkerTransport,
  PortableRevealContext,
  WorkerPayloadOptions,
  WorkerPayloadValues,
  FromWorkerPayloadOptions,
  ReceivedWorkerPayload,
} from '@platform-sec/sensitive-string-lite/worker';
