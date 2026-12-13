/**
 * How many plaintext copies a worker handoff leaves, and where, measured.
 *
 * `fromWorkerPayload()` consumes its payload, which deletes the value from the
 * object the worker holds. Structured cloning has copied the value by then, so
 * this file counts the copies rather than arguing about them, with the two
 * instruments `sealing-retention.timing.test.ts` uses and for the reasons it
 * gives:
 *
 * - A **process dump**: the parent scans a child through `/proc/<pid>/mem`, so
 *   a count includes every dead copy that no allocation has overwritten and
 *   whose page is still mapped.
 * - A **heap snapshot** written inside each isolate, which counts the live
 *   strings of that isolate and nothing else. A snapshot runs a full collection
 *   first, so it never sees a dead copy.
 *
 * A worker thread shares its process, so a dump of the child is a dump of both
 * isolates at once, and nothing in an address says which isolate it belongs
 * to. `fixtures/worker-retention.mjs` pauses at seven phases (built, payload,
 * delivered, caller-dropped, worker-dropped, exited, released; the fixture's
 * header says what each means), and the snapshots give the live count per
 * isolate at each. For the dead copies the scan records addresses, and the
 * table follows the ones that first appear at `delivered`: those still present
 * once the worker's isolate is disposed were not in its heap. That is an
 * approximation and is read beside the snapshots, never alone: a collection in
 * the sending isolate between two phases can also move one of its own copies
 * to a new address, or free the page an old one was on.
 *
 * The axes: three storages (unsealed, `{ sealed: true }`, `fromBuffer`), two
 * receivers (`fromWorkerPayload` keeping the instance, `withWorkerPayload`
 * scoping it to the callback), two transports (`workerData`, `postMessage`
 * after start), the sending side's payload reference kept and then dropped
 * (the `caller-dropped` phase), and needle lengths either side of V8's large
 * object threshold. A dump count moves between runs, because a collection that
 * moves an object leaves the old copy behind; every case runs several times,
 * the table prints the spread, and only what held in every run is asserted.
 * `WORKER_RETENTION_REPEATS` changes the number of runs.
 *
 * Under `pnpm test:timing` and never `pnpm test`, for the reasons the sealing
 * probe gives. Every requirement (Linux, `/proc`, ptrace rights over a child,
 * the built `dist`, `global.gc` here and in both isolates of the child) is
 * checked first, and a missing one skips rather than passes.
 */
import { spawn } from 'node:child_process';
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { beforeEach, describe, expect, it } from 'vitest';

/**
 * This package's directory, from the working directory rather than from
 * `import.meta.url`, which the root type-check rejects in a file it compiles
 * as CommonJS. The same anchor as `sealing-retention.timing.test.ts`.
 */
const PACKAGE_DIR = existsSync(join(process.cwd(), 'packages', 'sensitive-core'))
  ? join(process.cwd(), 'packages', 'sensitive-core')
  : process.cwd();

const FIXTURES = join(PACKAGE_DIR, 'src', '__tests__', 'fixtures');
const FIXTURE = join(FIXTURES, 'worker-retention.mjs');
/** The sealing probe's fixture, for its `control` case. */
const CONTROL_FIXTURE = join(FIXTURES, 'sealing-memory.mjs');
const DIST = join(PACKAGE_DIR, 'dist', 'index.js');
/** Core's `dist` loads lite's, so both have to be built. */
const LITE_DIST = join(PACKAGE_DIR, '..', 'sensitive-lite', 'dist', 'index.js');

/**
 * Checked before every case rather than once, because a build elsewhere in the
 * workspace removes `dist` before it writes it again.
 */
function distBuilt(): boolean {
  return existsSync(DIST) && existsSync(LITE_DIST);
}

const HAS_GC = typeof global.gc === 'function';

const REPEATS = Math.max(1, Number(process.env['WORKER_RETENTION_REPEATS'] ?? 3) || 3);

/** At most this many children at once. Counts do not depend on load. */
const CONCURRENCY = 4;

const PHASES = [
  'built',
  'payload',
  'delivered',
  'caller-dropped',
  'worker-dropped',
  'exited',
  'released',
] as const;

type Phase = (typeof PHASES)[number];
type Storage = 'unsealed' | 'sealed' | 'bytes';
type Receive = 'from' | 'with';
type Transport = 'workerData' | 'postMessage';

interface Case {
  readonly storage: Storage;
  readonly receive: Receive;
  readonly transport: Transport;
  readonly length: number;
}

/**
 * Below and above V8's large object threshold (about 128 KiB on a 64-bit
 * build). A short string lives in pages a collection moves objects between, so
 * it leaves copies behind when it moves; a large one has a page of its own, is
 * never moved, and that page is unmapped when it dies, which takes the copy out
 * of a dump too. A 4 KiB needle behaved as the 32-byte one in exploration, so
 * it is not a case here.
 */
const SHORT = 32;
const LONG = 256 * 1024;

const STORAGES: readonly Storage[] = ['unsealed', 'sealed', 'bytes'];
const RECEIVES: readonly Receive[] = ['from', 'with'];
const TRANSPORTS: readonly Transport[] = ['workerData', 'postMessage'];

const CASES: readonly Case[] = [SHORT, LONG].flatMap((length) =>
  STORAGES.flatMap((storage) =>
    TRANSPORTS.flatMap((transport) =>
      RECEIVES.map((receive) => ({ storage, receive, transport, length }))
    )
  )
);

function caseName(c: Case): string {
  return `${c.storage} ${c.transport} ${c.receive} ${String(c.length)}B`;
}

// ---------------------------------------------------------------------------
// Instrument one: the cross-process scan, recording where each hit is.
// ---------------------------------------------------------------------------

/** Kernel-mapped pages that report as readable and fault when read. */
const UNREADABLE_REGIONS = new Set(['[vvar]', '[vdso]', '[vsyscall]', '[vvar_vclock]']);

/** Regions larger than this are V8's address-space reservation, not its data. */
const MAX_REGION_BYTES = 1 << 30;

const CHUNK_BYTES = 1 << 20;

/**
 * The address of every occurrence of `needle` in another process's memory.
 *
 * The sealing probe's scan, with one region class left out: a file-backed
 * mapping with no write permission holds the file's own bytes (the `node`
 * binary and its libraries, two thirds of a fresh process) and nothing the
 * process computed, so it can hold no copy and only costs read time.
 */
function scanProcess(pid: number, needle: Buffer): string[] {
  const maps = readFileSync(`/proc/${String(pid)}/maps`, 'utf8').split('\n');
  const fd = openSync(`/proc/${String(pid)}/mem`, 'r');
  // Room for the carried tail in front of each chunk, so a needle straddling
  // two chunks is found exactly once.
  const window = Buffer.allocUnsafe(CHUNK_BYTES + needle.length);
  const hits: string[] = [];

  try {
    for (const line of maps) {
      if (line === '') {
        continue;
      }

      const fields = line.trim().split(/\s+/);
      const range = fields[0] ?? '';
      const perms = fields[1] ?? '';
      const path = fields[5] ?? '';

      if (!perms.startsWith('r') || UNREADABLE_REGIONS.has(path)) {
        continue;
      }

      if (path.startsWith('/') && !perms.includes('w')) {
        continue;
      }

      const [startHex, endHex] = range.split('-');
      const start = BigInt(`0x${startHex ?? '0'}`);
      const end = BigInt(`0x${endHex ?? '0'}`);
      const size = end - start;

      if (size <= 0n || size > BigInt(MAX_REGION_BYTES)) {
        continue;
      }

      let offset = 0n;
      let carried = 0;

      while (offset < size) {
        const want = Number(
          size - offset < BigInt(CHUNK_BYTES) ? size - offset : BigInt(CHUNK_BYTES)
        );
        let read = 0;

        try {
          read = readSync(fd, window, carried, want, start + offset);
        } catch {
          break;
        }

        if (read <= 0) {
          break;
        }

        const filled = carried + read;
        const view = window.subarray(0, filled);
        const base = start + offset - BigInt(carried);
        let at = 0;

        for (;;) {
          const found = view.indexOf(needle, at);

          if (found === -1) {
            break;
          }

          hits.push((base + BigInt(found)).toString(16));
          at = found + 1;
        }

        carried = Math.min(needle.length - 1, filled);
        window.copy(window, 0, filled - carried, filled);
        offset += BigInt(read);
      }
    }
  } finally {
    closeSync(fd);
  }

  return hits;
}

// ---------------------------------------------------------------------------
// Instrument two: a heap snapshot per isolate, counted rather than searched.
// ---------------------------------------------------------------------------

/**
 * V8 names a string node by its first 1024 characters, so a longer needle is
 * matched on that prefix, which is random and so still unique.
 */
const SNAPSHOT_NAME_CHARS = 1024;

interface HeapSnapshotFile {
  snapshot: { meta: { node_fields: string[]; node_types: [string[], ...unknown[]] } };
  nodes: number[];
  strings: string[];
}

/**
 * The number of live string objects holding the needle.
 *
 * A byte search of the file would answer only whether, since the snapshot's
 * string table holds each distinct text once however many objects share it.
 */
function liveCopiesInSnapshot(path: string, needle: Buffer): number {
  const file = JSON.parse(readFileSync(path, 'utf8')) as HeapSnapshotFile;
  const text = needle.toString('latin1').slice(0, SNAPSHOT_NAME_CHARS);
  const names = new Set<number>();

  file.strings.forEach((name, index) => {
    if (name === text) {
      names.add(index);
    }
  });

  const fields = file.snapshot.meta.node_fields;
  const types = file.snapshot.meta.node_types[0];
  const stride = fields.length;
  const typeAt = fields.indexOf('type');
  const nameAt = fields.indexOf('name');
  const stringTypes = new Set(
    ['string', 'sliced string', 'concatenated string'].map((type) => types.indexOf(type))
  );
  let copies = 0;

  for (let node = 0; node < file.nodes.length; node += stride) {
    if (
      stringTypes.has(file.nodes[node + typeAt] ?? -1) &&
      names.has(file.nodes[node + nameAt] ?? -1)
    ) {
      copies += 1;
    }
  }

  return copies;
}

// ---------------------------------------------------------------------------
// Driving the fixture.
// ---------------------------------------------------------------------------

interface PhaseReport {
  readonly gc: boolean;
  readonly main?: string;
  readonly worker?: string;
}

class NoGcError extends Error {}

/**
 * Run one handoff in a child and call `observe` at every phase, while the
 * child waits.
 */
async function drive(
  config: Case & { snapshots?: string },
  observe: (phase: Phase, report: PhaseReport, needle: Buffer, pid: number) => void
): Promise<void> {
  const child = spawn(process.execPath, ['--expose-gc', FIXTURE, JSON.stringify(config)], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (data: Buffer) => {
    stderr += data.toString('utf8');
  });

  let needle: Buffer | undefined;
  const seen: Phase[] = [];
  const timer = setTimeout(() => child.kill('SIGKILL'), 90_000);

  try {
    for await (const line of createInterface({ input: child.stdout })) {
      if (line.startsWith('NEEDLE ')) {
        needle = Buffer.from(line.slice('NEEDLE '.length), 'hex');
        continue;
      }

      const match = /^PHASE (\S+) (.*)$/.exec(line);

      if (match === null || needle === undefined) {
        continue;
      }

      const phase = match[1] as Phase;
      const report = JSON.parse(match[2] ?? '{}') as PhaseReport;

      if (!report.gc) {
        throw new NoGcError(`${caseName(config)}: global.gc missing in the child`);
      }

      observe(phase, report, needle, child.pid!);
      seen.push(phase);
      child.stdin.write('next\n');
    }
  } finally {
    clearTimeout(timer);
    child.kill('SIGKILL');
  }

  if (seen.length !== PHASES.length) {
    throw new Error(
      `${caseName(config)}: reached ${seen.join(', ') || 'no phase'}; stderr: ${stderr}`
    );
  }
}

/** One scanned run: the addresses of every copy at every phase. */
interface ScanRun {
  readonly counts: Record<Phase, number>;
  /** Copies at an address the `payload` phase did not have. */
  readonly handoff: number;
  /** Of those, the ones still present once the worker's isolate is gone. */
  readonly outlivesWorker: number;
  /** Of those, the ones still present when the program holds no reference. */
  readonly residue: number;
}

async function scanRun(c: Case): Promise<ScanRun> {
  const at = {} as Record<Phase, Set<string>>;

  await drive(c, (phase, _report, needle, pid) => {
    at[phase] = new Set(scanProcess(pid, needle));
  });

  const counts = {} as Record<Phase, number>;

  for (const phase of PHASES) {
    // Minus one: the child holds the needle itself, in a `Buffer` that never
    // moves, so it is one address present at every phase.
    counts[phase] = at[phase].size - 1;
  }

  const fresh = [...at.delivered].filter((address) => !at.payload.has(address));

  return {
    counts,
    handoff: fresh.length,
    outlivesWorker: fresh.filter((address) => at.exited.has(address)).length,
    residue: fresh.filter((address) => at.released.has(address)).length,
  };
}

/** One snapshot run: the live copies in each isolate at every phase. */
interface SnapshotRun {
  readonly main: Record<Phase, number>;
  /** `null` where there was no worker. */
  readonly worker: Record<Phase, number | null>;
}

async function snapshotRun(c: Case): Promise<SnapshotRun> {
  const dir = mkdtempSync(join(tmpdir(), 'sensitive-worker-retention-'));
  const main = {} as Record<Phase, number>;
  const worker = {} as Record<Phase, number | null>;

  try {
    await drive({ ...c, snapshots: dir }, (phase, report, needle) => {
      main[phase] = liveCopiesInSnapshot(report.main!, needle);
      worker[phase] =
        report.worker === undefined ? null : liveCopiesInSnapshot(report.worker, needle);
      rmSync(report.main!, { force: true });
      if (report.worker !== undefined) rmSync(report.worker, { force: true });
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  return { main, worker };
}

/** Run `jobs` at most `CONCURRENCY` at a time, results in order. */
async function pooled<T>(jobs: (() => Promise<T>)[]): Promise<T[]> {
  const results: T[] = new Array<T>(jobs.length);
  let next = 0;

  const lane = async (): Promise<void> => {
    while (next < jobs.length) {
      const index = next++;
      results[index] = await jobs[index]!();
    }
  };

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, jobs.length) }, lane));
  return results;
}

/** Whether the scan can see a child: the sealing probe's control holds nothing. */
async function scannerWorks(): Promise<boolean> {
  if (process.platform !== 'linux' || !existsSync('/proc/self/maps') || !distBuilt()) {
    return false;
  }

  const child = spawn(process.execPath, ['--expose-gc', CONTROL_FIXTURE, 'control'], {
    stdio: ['ignore', 'pipe', 'ignore'],
  });

  try {
    for await (const line of createInterface({ input: child.stdout })) {
      return scanProcess(child.pid!, Buffer.from(line.trim(), 'hex')).length === 1;
    }
    return false;
  } catch {
    return false;
  } finally {
    child.kill('SIGKILL');
  }
}

// ---------------------------------------------------------------------------
// The table.
// ---------------------------------------------------------------------------

const scans = new Map<string, ScanRun[]>();
const snapshots = new Map<string, SnapshotRun[]>();

function spread(values: readonly number[]): string {
  const low = Math.min(...values);
  const high = Math.max(...values);
  return low === high ? String(low) : `${String(low)}-${String(high)}`;
}

function liveCell(runs: readonly SnapshotRun[], phase: Phase): string {
  const main = spread(runs.map((run) => run.main[phase]));
  const workers = runs.map((run) => run.worker[phase]);
  const worker = workers.some((count) => count === null)
    ? '-'
    : spread(workers.map((count) => count ?? 0));
  return `${main}/${worker}`;
}

/** Columns padded to their widest cell, with no trailing padding. */
function layout(rows: readonly (readonly string[])[]): string {
  const widths = (rows[0] ?? []).map((_, column) =>
    Math.max(...rows.map((row) => (row[column] ?? '').length))
  );
  return rows
    .map((row) =>
      row
        .map((cell, column) => cell.padEnd(widths[column] ?? 0))
        .join('  ')
        .trimEnd()
    )
    .join('\n');
}

function printTable(): void {
  const header = ['case', ...PHASES];
  const dump: string[][] = [[...header, 'new', 'outlive', 'residue']];
  const live: string[][] = [header];

  for (const c of CASES) {
    const name = caseName(c);
    const scanned = scans.get(name);
    const snapped = snapshots.get(name);

    if (scanned !== undefined) {
      const column = (read: (run: ScanRun) => number) => spread(scanned.map(read));
      dump.push([
        name,
        ...PHASES.map((phase) => column((run) => run.counts[phase])),
        column((run) => run.handoff),
        column((run) => run.outlivesWorker),
        column((run) => run.residue),
      ]);
    }

    if (snapped !== undefined) {
      live.push([name, ...PHASES.map((phase) => liveCell(snapped, phase))]);
    }
  }

  // eslint-disable-next-line no-console
  console.log(
    `Worker handoff retention, ${String(REPEATS)} runs per case, Node ${process.version}\n\n` +
      'Process dump: copies in process memory beyond the needle, min-max across runs.\n' +
      'new: copies at an address the payload phase did not have, at delivered.\n' +
      'outlive, residue: how many of those are still there at exited and at released.\n\n' +
      layout(dump) +
      '\n\nHeap snapshots: live strings holding the value, main/worker (- with no worker).\n\n' +
      layout(live)
  );
}

// ---------------------------------------------------------------------------

describe('a worker handoff, as a process dump sees it', () => {
  let canScan: boolean | undefined;

  beforeEach(async (context) => {
    canScan ??= HAS_GC && (await scannerWorks());
    if (!canScan || !distBuilt()) {
      context.skip();
    }
  });

  for (const c of CASES) {
    it(caseName(c), async (context) => {
      let runs: ScanRun[];

      try {
        runs = await pooled(Array.from({ length: REPEATS }, () => () => scanRun(c)));
      } catch (error) {
        if (error instanceof NoGcError) {
          context.skip();
        }
        throw error;
      }

      scans.set(caseName(c), runs);
      assertDump(c, runs);
    });
  }
});

describe('a worker handoff, as a heap snapshot of each isolate sees it', () => {
  beforeEach((context) => {
    if (!HAS_GC || !distBuilt()) {
      context.skip();
    }
  });

  for (const c of CASES.filter((each) => each.length === SHORT)) {
    it(caseName(c), async (context) => {
      let runs: SnapshotRun[];

      try {
        runs = await pooled(Array.from({ length: REPEATS }, () => () => snapshotRun(c)));
      } catch (error) {
        if (error instanceof NoGcError) {
          context.skip();
        }
        throw error;
      }

      snapshots.set(caseName(c), runs);
      for (const run of runs) {
        assertLive(c, run);
      }
    });
  }
});

describe('the measured table', () => {
  // A test rather than an `afterAll`, whose console output Vitest does not
  // print. Last in the file, so every case above has run; skipped when none of
  // them measured anything.
  it('prints every case with its spread across runs', (context) => {
    if (scans.size === 0 && snapshots.size === 0) {
      context.skip();
    }

    printTable();
  });
});

// ---------------------------------------------------------------------------
// What held in every run.
// ---------------------------------------------------------------------------

/**
 * The live copies in each isolate at each phase, as every snapshot run found
 * them. Not a model of what should happen: a record of what did, and stable
 * because a snapshot collects first, so allocation history cannot move it.
 *
 * - The sending side holds one string for an unsealed value, which its payload
 *   shares rather than copies. A sealed value holds none, and
 *   `toWorkerPayload()` decrypts it into a string the payload holds until the
 *   caller drops the payload, `fromBuffer` included.
 * - The worker holds one string for as long as the rebuilt instance lives when
 *   the sender's value was unsealed. Consumption deletes the payload's
 *   reference to that same string, so it removes no copy. A sealed or
 *   `fromBuffer` value is rebuilt sealed, so once the payload is consumed the
 *   worker holds no live string. Under `withWorkerPayload` nothing is live once
 *   the callback has returned.
 */
function expectedLive(c: Case): SnapshotRun {
  const parentKeeps = c.storage === 'unsealed' ? 1 : 0;
  const workerKeeps = c.receive === 'from' && c.storage === 'unsealed' ? 1 : 0;
  const idle = c.transport === 'postMessage' ? 0 : null;

  return {
    main: {
      built: parentKeeps,
      payload: 1,
      delivered: 1,
      'caller-dropped': parentKeeps,
      'worker-dropped': parentKeeps,
      exited: parentKeeps,
      released: 0,
    },
    worker: {
      built: idle,
      payload: idle,
      delivered: workerKeeps,
      'caller-dropped': workerKeeps,
      'worker-dropped': 0,
      exited: null,
      released: null,
    },
  };
}

function assertLive(c: Case, run: SnapshotRun): void {
  expect(run).toEqual(expectedLive(c));
}

function assertDump(c: Case, runs: readonly ScanRun[]): void {
  const live = expectedLive(c);

  for (const run of runs) {
    for (const phase of PHASES) {
      // A live string is in memory, so a dump holds at least what the
      // snapshots hold. The two instruments agree on this much in every run.
      expect(run.counts[phase], phase).toBeGreaterThanOrEqual(
        live.main[phase] + (live.worker[phase] ?? 0)
      );
    }

    if (c.storage === 'bytes') {
      // The floor `fromBuffer` is for, and the handoff is what breaks it.
      expect(run.counts.built).toBe(0);
    }
  }
}
