/**
 * One worker handoff, built in a child process and paused at each step so the
 * parent can count the plaintext copies in it.
 *
 * `worker-retention.timing.test.ts` drives this. It is the same arrangement as
 * `sealing-memory.mjs`, for the reason given there: a scanner reading its own
 * `/proc/self/mem` finds the needle in its own read buffer. What is new is that
 * a worker thread shares the process, so one scan sees both isolates and cannot
 * tell them apart by address. Copies are attributed by when they appear and
 * disappear instead, across the phases below, and by a heap snapshot taken
 * inside each isolate, which counts live strings per isolate and nothing else.
 *
 * The phases, in order. Every one is preceded by a full collection in each live
 * isolate, so a count is what survives collection, never a young-generation
 * object waiting for a scavenge.
 *
 * - `built`: the sending side holds the value and nothing else.
 * - `payload`: `toWorkerPayload()` has returned and the caller holds the result.
 * - `delivered`: the worker has received the payload, rebuilt the value, read
 *   it once and consumed the payload. Under `from` it keeps the instance; under
 *   `with` the callback has returned and the instance is unreachable.
 * - `caller-dropped`: the sending side has dropped its payload reference.
 * - `worker-dropped`: the worker has dropped its instance (a no-op under `with`).
 * - `exited`: the worker has been terminated and its isolate disposed.
 * - `released`: the sending side has dropped its own value too. What a dump
 *   finds now is what outlives every reference the program held.
 *
 * Arguments, one JSON object in `argv[2]`:
 * - `storage`: `unsealed`, `sealed` (`{ sealed: true }` on the constructor) or
 *   `bytes` (`SensitiveString.fromBuffer`).
 * - `receive`: `from` (`fromWorkerPayload`, instance kept) or `with`
 *   (`withWorkerPayload`, instance scoped to the callback).
 * - `transport`: `workerData` or `postMessage`. Under `postMessage` the worker
 *   starts idle before `built`, so its start-up is not inside any delta.
 * - `length`: the needle's length in bytes.
 * - `snapshots`: a directory, to write a heap snapshot of each live isolate at
 *   each phase instead of being scanned. A snapshot is a large allocation that
 *   holds the needle, so a run that writes them is never scanned.
 *
 * Protocol: one `NEEDLE <hex>` line, then a `PHASE <name> <json>` line per
 * phase, each answered by a `next` line on stdin. This exits after the last
 * phase, or as soon as stdin closes, so a parent that dies leaves no child. The hex form is not the needle's bytes, so printing it adds
 * no hit; the needle `Buffer` itself is one hit in every scan, which the parent
 * subtracts.
 *
 * Imports the package by name, which resolves to the built `dist`, as the other
 * fixtures do. Both isolates load it from this one file.
 */
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { writeHeapSnapshot } from 'node:v8';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import {
  fromWorkerPayload,
  toWorkerPayload,
  withWorkerPayload,
} from '@platform-sec/sensitive-string-core/worker';

/** Collect hard enough that a released representation is actually gone. */
function collect() {
  for (let round = 0; round < 6; round++) {
    global.gc?.();
  }
}

const AUDIT = { auditReveal() {} };

if (isMainThread) {
  await main();
} else {
  thread();
}

// ---------------------------------------------------------------------------
// The receiving isolate.
// ---------------------------------------------------------------------------

function thread() {
  const { receive } = workerData.config;
  let held;

  /**
   * Rebuild, read once, consume. Inside a function so nothing but `held`
   * outlives it: the payload object itself stays reachable through
   * `workerData` or not at all, which is what a real worker does.
   */
  const accept = (payload) => {
    if (receive === 'from') {
      held = fromWorkerPayload(payload, AUDIT).values.token;
      void held.reveal().length;
    } else {
      void withWorkerPayload(payload, AUDIT, ({ token }) => token.reveal().length);
    }

    collect();
    parentPort.postMessage({ done: 'received', gc: typeof global.gc === 'function' });
  };

  parentPort.on('message', (message) => {
    switch (message?.cmd) {
      case 'gc':
        collect();
        parentPort.postMessage({ done: 'gc' });
        return;
      case 'drop':
        held = undefined;
        collect();
        parentPort.postMessage({ done: 'drop' });
        return;
      case 'snapshot':
        writeHeapSnapshot(message.path);
        parentPort.postMessage({ done: 'snapshot' });
        return;
      default:
        accept(message);
    }
  });

  if (workerData.payload !== undefined) {
    accept(workerData.payload);
  } else {
    parentPort.postMessage({ done: 'ready', gc: typeof global.gc === 'function' });
  }
}

// ---------------------------------------------------------------------------
// The sending isolate.
// ---------------------------------------------------------------------------

async function main() {
  const config = JSON.parse(process.argv[2] ?? '{}');
  const { storage, transport, length, snapshots } = config;

  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

  /**
   * The needle: printable ASCII, so `fromBuffer` accepts it and V8 stores its
   * string form one byte per character, byte for byte the needle. Mapped in
   * place, so no other buffer ever held these bytes.
   */
  const needle = randomBytes(length);
  for (let at = 0; at < needle.length; at++) {
    needle[at] = ALPHABET.charCodeAt(needle[at] % ALPHABET.length);
  }

  const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
  let worker;
  let workerGc = true;
  let phase = 0;

  /** Send a command to the worker and wait for its acknowledgement. */
  const ask = (message, done) =>
    new Promise((resolve, reject) => {
      const onMessage = (reply) => {
        if (reply?.done === done) {
          worker.off('message', onMessage);
          worker.off('error', reject);
          if (reply.gc === false) workerGc = false;
          resolve(reply);
        }
      };
      worker.on('message', onMessage);
      worker.once('error', reject);
      if (message !== undefined) worker.postMessage(message);
    });

  const start = (payload) => {
    worker = new Worker(new URL(import.meta.url), {
      workerData: payload === undefined ? { config } : { config, payload },
    });
  };

  /** Collect in every live isolate, then report the phase and wait. */
  const checkpoint = async (name) => {
    collect();
    if (worker !== undefined) await ask({ cmd: 'gc' }, 'gc');
    collect();

    const files = {};
    if (snapshots !== undefined) {
      files.main = writeHeapSnapshot(join(snapshots, `${String(phase)}-main.heapsnapshot`));
      if (worker !== undefined) {
        files.worker = join(snapshots, `${String(phase)}-worker.heapsnapshot`);
        await ask({ cmd: 'snapshot', path: files.worker }, 'snapshot');
      }
    }

    phase += 1;
    const report = { gc: typeof global.gc === 'function' && workerGc, ...files };
    process.stdout.write(`PHASE ${name} ${JSON.stringify(report)}\n`);

    // A closed stdin means the parent is gone: leave rather than idle forever.
    if ((await lines.next()).done === true) {
      process.exit(0);
    }
  };

  /** The value, built in a function so its source is unreachable after. */
  const build = () => {
    if (storage === 'bytes') {
      return SensitiveString.fromBuffer(Buffer.from(needle), 'credential', 'probe');
    }
    const options = storage === 'sealed' ? { sealed: true } : undefined;
    return new SensitiveString(needle.toString('latin1'), 'credential', 'probe', options);
  };

  process.stdout.write(`NEEDLE ${needle.toString('hex')}\n`);

  if (transport === 'postMessage') {
    start(undefined);
    await ask(undefined, 'ready');
  }

  let value = build();
  await checkpoint('built');

  let payload = toWorkerPayload({ token: value });
  await checkpoint('payload');

  if (transport === 'postMessage') {
    const received = ask(undefined, 'received');
    worker.postMessage(payload);
    await received;
  } else {
    start(payload);
    await ask(undefined, 'received');
  }
  await checkpoint('delivered');

  payload = undefined;
  await checkpoint('caller-dropped');

  await ask({ cmd: 'drop' }, 'drop');
  await checkpoint('worker-dropped');

  await worker.terminate();
  worker = undefined;
  await checkpoint('exited');

  value = undefined;
  void value;
  await checkpoint('released');
  process.exit(0);
}
