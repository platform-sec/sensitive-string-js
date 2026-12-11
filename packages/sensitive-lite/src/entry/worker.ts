/**
 * `@platform-sec/sensitive-string-lite/worker`: The worker thread and child process handoff, made
 * for a class, with the context required.
 */

export {
  workerFor,
  toWorkerPayload,
  MalformedWorkerPayloadError,
  ConsumedWorkerPayloadError,
  MissingWorkerValueError,
  UnregisteredClassError,
  UnauditedWorkerError,
  UnportableDataError,
  UnshareableConstraintError,
  type WorkerFor,
  type WorkerTransport,
  type SensitiveValues,
  type AnySensitiveValues,
  type PortableRevealContext,
  type WorkerPayloadOptions,
  type ExplicitWorkerPayloadOptions,
  type WorkerPayloadValues,
  type WorkerPayload,
  type FromWorkerPayloadOptions,
  type ReceivedWorkerPayload,
} from '../worker.js';
