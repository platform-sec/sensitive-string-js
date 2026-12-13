/**
 * Reports what arrived across a thread or process boundary, as the receiving
 * side holds it: `JSON.stringify` and `util.inspect` of every message, and of
 * `workerData` once at start. Runs as a `Worker` (replies on `parentPort`) or
 * as a forked child (replies through `process.send`, under whatever
 * `serialization` the parent forked it with).
 *
 * The reply also says whether what arrived is a value of the class this side
 * loaded and whether it still has a `reveal()`. A clone keeps neither, which is
 * what makes it a copy of the value's own properties and nothing else.
 *
 * Imports the package by name, as `worker-consume.mjs` does: plain Node loads
 * the built `dist`, so the check is against the class a consumer would have.
 */
import { inspect } from 'node:util';
import { isMainThread, parentPort, workerData } from 'node:worker_threads';

import { Sensitive } from '@platform-sec/sensitive-string-core';

const reply = isMainThread
  ? (message) => process.send(message)
  : (message) => parentPort.postMessage(message);

function describe(source, received) {
  const inner =
    typeof received === 'object' && received !== null && 'token' in received
      ? received.token
      : received;
  return {
    source,
    json: JSON.stringify(received) ?? 'undefined',
    inspect: inspect(received, { depth: null, showHidden: true, getters: true }),
    isInstance: inner instanceof Sensitive,
    hasReveal: typeof inner?.reveal === 'function',
  };
}

if (!isMainThread && workerData !== undefined && workerData !== null) {
  reply(describe('workerData', workerData));
}

(isMainThread ? process : parentPort).on('message', (message) => {
  reply(describe('message', message));
});

if (isMainThread) {
  process.send({ source: 'ready' });
}
