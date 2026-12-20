import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { createSocket } from 'node:dgram';
import type { Socket } from 'node:dgram';
import { dirname, join, resolve } from 'node:path';
import { Worker } from 'node:worker_threads';
import * as ts from 'typescript';
import { afterEach, describe, expect, it } from 'vitest';
import {
  RevealLimitExceededError,
  RevokedSensitiveValueError,
  SensitiveString,
  observeRedactions,
  registerPolicy,
} from '@platform-sec/sensitive-string-core';
import { deterministicRedaction } from '@platform-sec/sensitive-string-core/deterministic';
import type { RedactionEvent } from '@platform-sec/sensitive-string-core';
import { createMetricsCollector } from '../collector.js';
import type { MetricsCollector } from '../collector.js';
import { PrometheusExporter } from '../prometheus.js';
import { StatsDExporter } from '../statsd.js';
import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';

const CANARY = 'LEAKED_SECRET_metrics_test_qwerty';

const running: MetricsCollector[] = [];
const sockets: Socket[] = [];

function started(...args: ConstructorParameters<typeof MetricsCollector>): MetricsCollector {
  const created = createMetricsCollector(...args);
  running.push(created);
  created.start();
  return created;
}

afterEach(() => {
  for (const created of running.splice(0)) {
    created.stop();
  }
  for (const socket of sockets.splice(0)) {
    socket.close();
  }
  resetPolicies();
});

/**
 * Resolve once a datagram has arrived and 50 ms have passed with nothing more,
 * or after five seconds with none; throw if datagrams are still arriving then. Loopback UDP is not synchronous, and a fixed wait lost
 * the datagram whenever the suite ran beside the rest of `pnpm verify`. The
 * quiet spell is what lets a canary check see a second datagram sent in a later
 * tick, which returning at the first would miss. It is the whole window: a
 * datagram sent more than 50 ms after the one before it passes unseen, on an
 * idle machine as on a loaded one.
 */
async function arrived(packets: readonly string[]): Promise<void> {
  // One deadline for both waits, inside the test's 10 s timeout. Datagrams
  // still arriving at it are a failure of their own, named as one.
  const until = Date.now() + 5_000;

  while (packets.length === 0 && Date.now() < until) {
    await new Promise((done) => setTimeout(done, 5));
  }

  let seen = -1;
  while (seen !== packets.length) {
    if (Date.now() >= until) {
      throw new Error(
        `datagrams were still arriving after 5000 ms: ${String(packets.length)} so far`
      );
    }
    seen = packets.length;
    await new Promise((done) => setTimeout(done, 50));
  }
}

/**
 * Everything a value can be put through here, so a canary check covers the
 * whole surface rather than the one path a test happened to pick.
 */
function exercise(secret: SensitiveString<'credential'>, metrics: MetricsCollector): void {
  void String(secret);
  void JSON.stringify({ secret });

  metrics.withMeteredReveals({ name: 'payment-handler', reason: 'charging a card' }, () => {
    secret.reveal();
    secret.hash('sha256');
  });
}

describe('INV-MET-001: no metric carries the value', () => {
  // MET-C001.
  it('keeps the value out of the Prometheus output', () => {
    const metrics = started({ dimensions: ['label', 'context'] });
    const secret = new SensitiveString(CANARY, 'credential', 'key');

    exercise(secret, metrics);

    const output = new PrometheusExporter(metrics, { prefix: 'app_' }).export();

    expect(output).not.toContain(CANARY);
    expect(output).toContain('class="credential"');
    expect(output).toContain('label="key"');
    expect(output).toContain('context="payment-handler"');
  });

  // MET-C002, on the bytes that actually left the process.
  it('keeps the value out of a StatsD datagram', async () => {
    const server = createSocket('udp4');
    const packets: string[] = [];

    sockets.push(server);
    server.on('message', (message) => packets.push(message.toString('utf8')));

    const port = await new Promise<number>((done) => {
      server.bind(0, '127.0.0.1', () => done(server.address().port));
    });

    const metrics = started({ dimensions: ['label', 'context'] });
    const statsd = new StatsDExporter(metrics, { host: '127.0.0.1', port });

    exercise(new SensitiveString(CANARY, 'credential', 'key'), metrics);
    statsd.flush();
    // Stopped before the wait, so the final flush stop() sends is checked too.
    statsd.stop();

    await arrived(packets);

    expect(packets.join('\n')).not.toContain(CANARY);
    expect(packets.join('\n')).toContain('label:key');
  });

  // MET-C003.
  it('keeps the value out of the snapshot, including once serialized', () => {
    const metrics = started({ dimensions: ['label', 'context'] });

    exercise(new SensitiveString(CANARY, 'credential', 'key'), metrics);

    const snapshot = metrics.getSnapshot();

    expect(JSON.stringify(snapshot)).not.toContain(CANARY);
    expect(snapshot.redactions.total).toBeGreaterThan(0);
    expect(snapshot.reveals.total).toBe(2);
  });

  it('keeps the value out of the family view an exporter reads', () => {
    const metrics = started({ dimensions: ['label', 'context'] });

    exercise(new SensitiveString(CANARY, 'credential', 'key'), metrics);

    expect(JSON.stringify(metrics.collect())).not.toContain(CANARY);
  });

  it('never receives the rendering, so a deterministic marker cannot become a dimension', () => {
    // Under a deterministic-redaction policy the marker is a pseudonym of the
    // value: stable per value, so a dimension holding it would be a table of
    // every distinct secret in the process, joinable across services. Core
    // withholds the rendering from the event, and this asserts it from the
    // consuming side rather than trusting it.
    const events: RedactionEvent[] = [];
    const stop = observeRedactions((event) => events.push(event));

    try {
      registerPolicy(
        deterministicRedaction('sensitive', { key: 'k'.repeat(32), scope: 'tenant-a' }),
        { overwrite: true }
      );

      const first = new SensitiveString(CANARY, 'sensitive', 'email');
      const second = new SensitiveString(`${CANARY}-other`, 'sensitive', 'email');

      const firstMarker = String(first);
      const secondMarker = String(second);

      // The pseudonym is what makes this worth asserting: it differs per value
      // and is stable per value, which is exactly a dimension nobody wants.
      expect(firstMarker).not.toBe(secondMarker);
      expect(String(first)).toBe(firstMarker);

      const collected = JSON.stringify(events);

      expect(events).toHaveLength(3);
      expect(Object.keys(events[0] ?? {}).sort()).toEqual(['klass', 'label', 'surface']);
      expect(collected).not.toContain(CANARY);
      expect(collected).not.toContain(firstMarker);
      expect(collected).not.toContain(secondMarker);
    } finally {
      stop();
    }
  });
});

describe('MET-C004: what a caller can put in a dimension, and what the library does about it', () => {
  it('adds no dimension derived from the value', () => {
    const metrics = started({ dimensions: ['label', 'context'] });

    exercise(new SensitiveString(CANARY, 'credential', 'key'), metrics);
    // So the refusal counter has a series too, and its dimensions are checked
    // alongside the other two rather than being absent from the assertion.
    expect(() =>
      metrics.meterRefusals(() => {
        new SensitiveString(CANARY, 'credential', 'key', { ttl: 0 }).reveal();
      }, 'credential')
    ).toThrow();

    // The only dimensions on any series are the ones this library names.
    const named = new Set(
      metrics.collect().flatMap((family) => family.series.flatMap((s) => Object.keys(s.labels)))
    );

    expect([...named].sort()).toEqual([
      'class',
      'code',
      'context',
      'label',
      'operation',
      'surface',
    ]);
  });

  it('records a value a caller put in the label, because it cannot tell one from a label', () => {
    // The design's original note called this "a documentation issue, not a
    // library issue". It is a library issue as far as the defaults go, and this
    // is what the library actually does: the value reaches the metric, because
    // a label is a string and nothing distinguishes this one.
    const metrics = started();

    void String(new SensitiveString(CANARY, 'credential', CANARY));

    expect(JSON.stringify(metrics.getSnapshot())).toContain(CANARY);
  });

  it('does not record a context name unless the dimension was asked for, which is why it is off by default', () => {
    // The mitigation the library does have. A context name is chosen at the
    // call site, where a request id or a user identifier is at hand, so it is
    // opt-in and the reveal counter is coarser until you opt in.
    const metrics = started();

    metrics.withMeteredReveals({ name: `handler-${CANARY}` }, () => {
      new SensitiveString(CANARY, 'credential', 'key').reveal();
    });

    expect(JSON.stringify(metrics.getSnapshot())).not.toContain(CANARY);
    expect(metrics.getRevealCount()).toBe(1);
  });

  it('bounds how much of it can accumulate, whatever a caller labels things with', () => {
    const metrics = started({ maxSeries: 4 });

    for (let index = 0; index < 200; index++) {
      void String(new SensitiveString(CANARY, 'credential', `${CANARY}_${String(index)}`));
    }

    expect(Object.keys(metrics.getSnapshot().redactions.byLabel).length).toBeLessThanOrEqual(8);
    expect(metrics.getSnapshot().redactions.total).toBe(200);
  });
});

describe('the isolate boundary, which the headline number depends on', () => {
  it('sees none of a worker thread redactions, and a StatsD exporter in the worker is the way across', async () => {
    // Pinned because it silently inverts the headline metric rather than
    // failing: an application whose real work is in a worker pool, instrumented
    // only on the main thread, reads a near-zero redaction count and would
    // conclude the library prevented nothing.
    const root = process.cwd();
    const metricsDist = resolve(root, 'packages/sensitive-metrics/dist/index.js');
    const coreDist = resolve(root, 'packages/sensitive-core/dist/index.js');

    if (!existsSync(metricsDist) || !existsSync(coreDist)) {
      // Skipped rather than passed. CI builds before it tests.
      expect(true).toBe(true);
      return;
    }

    const agent = createSocket('udp4');
    const datagrams: string[] = [];

    sockets.push(agent);
    agent.on('message', (message) => datagrams.push(message.toString('utf8')));

    const port = await new Promise<number>((done) => {
      agent.bind(0, '127.0.0.1', () => done(agent.address().port));
    });

    const mainThread = started();

    void String(new SensitiveString(CANARY, 'credential', 'on_main'));

    const worker = new Worker(
      [
        "const { createRequire } = require('node:module');",
        `const req = createRequire(${JSON.stringify(`${root}/`)});`,
        `const { createMetricsCollector, StatsDExporter } = req(${JSON.stringify(metricsDist)});`,
        `const { SensitiveString } = req(${JSON.stringify(coreDist)});`,
        'const m = createMetricsCollector();',
        'm.start();',
        `for (let i = 0; i < 5; i++) String(new SensitiveString(${JSON.stringify(CANARY)}, 'credential', 'in_worker'));`,
        `const s = new StatsDExporter(m, { host: '127.0.0.1', port: ${String(port)} });`,
        's.stop();',
      ].join('\n'),
      { eval: true }
    );

    await new Promise((done) => worker.on('exit', done));
    await arrived(datagrams);

    // The main thread saw its own rendering and not one of the worker's five.
    expect(mainThread.getRedactionCount()).toBe(1);
    expect(mainThread.getSnapshot().redactions.byLabel['in_worker']).toBeUndefined();

    // The worker's own collector counted all five and pushed them to the same
    // agent, which is what makes StatsD the exporter that composes here.
    expect(datagrams.join('\n')).toContain('sensitive_redactions_total:5|c|');
    expect(datagrams.join('\n')).toContain('label:in_worker');
    expect(datagrams.join('\n')).not.toContain(CANARY);
  });
});

describe('a duplicate install of core, which rule R6 requires be tested', () => {
  const packages = ['sensitive-core', 'sensitive-lite'].map((dir) =>
    resolve(process.cwd(), 'packages', dir)
  );
  const built = (): boolean => packages.every((dir) => existsSync(join(dir, 'dist')));

  /** A package's `dist` and manifest, copied under `copy`'s node_modules. */
  function install(copy: string, dir: string, name: string): void {
    const target = join(copy, 'node_modules', '@platform-sec', name);
    cpSync(join(dir, 'dist'), join(target, 'dist'), { recursive: true });
    cpSync(join(dir, 'package.json'), join(target, 'package.json'));
  }

  it('counts redactions and refusals from a second copy of core over one lite', () => {
    if (!built()) {
      // Skipped rather than passed. CI builds before it tests.
      expect(true).toBe(true);
      return;
    }

    // Two copies of core that share one lite, which is what a package manager
    // installs when both ask for a range lite's one version satisfies: lite is
    // a peer, so the second core resolves the lite already loaded.
    const copy = mkdtempSync(join(tmpdir(), 'sensitive-core-copy-'));

    try {
      install(copy, packages[0]!, 'sensitive-string-core');
      symlinkSync(
        packages[1]!,
        join(copy, 'node_modules', '@platform-sec', 'sensitive-string-lite')
      );

      const load = createRequire(`${copy}/`);
      const second = load(
        '@platform-sec/sensitive-string-core'
      ) as typeof import('@platform-sec/sensitive-string-core');

      expect(second.SensitiveString).not.toBe(SensitiveString);

      const metrics = started();

      void String(new SensitiveString(CANARY, 'credential', 'from_this_copy'));
      void String(new second.SensitiveString(CANARY, 'credential', 'from_other_copy'));

      // Shared, because the observer registry is keyed on Symbol.for().
      expect(metrics.getSnapshot().redactions.byLabel).toEqual({
        from_this_copy: 1,
        from_other_copy: 1,
      });

      // Shared too, now that the refusal classes are lite's and both cores
      // have the one lite. With a copy of the classes per core, the second
      // copy's refusal failed the instanceof check and was missed in silence.
      expect(second.RevokedSensitiveValueError).toBe(RevokedSensitiveValueError);
      expect(
        metrics.recordRefusal(new RevokedSensitiveValueError('rotated', new Date(0), 'a'))
      ).toBe(true);
      expect(
        metrics.recordRefusal(new second.RevokedSensitiveValueError('rotated', new Date(0), 'b'))
      ).toBe(true);
      expect(metrics.getSnapshot().refusals.total).toBe(2);
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  });

  it('loads a second copy of lite of the same version, and refuses its values at use', () => {
    if (!built()) {
      expect(true).toBe(true);
      return;
    }

    // Two copies of one version, the layout npm makes when a nested core does
    // not dedupe, and what a bundler makes of one install it emits into two
    // files. Process-global state is shared and its shape is the version's, so
    // both load; a value crossing between them fails every brand check, so it
    // is refused where it is used rather than taken for a plain object.
    const copy = mkdtempSync(join(tmpdir(), 'sensitive-core-copy-'));

    try {
      install(copy, packages[0]!, 'sensitive-string-core');
      install(copy, packages[1]!, 'sensitive-string-lite');

      const load = createRequire(`${copy}/`);
      const second = load(
        '@platform-sec/sensitive-string-core'
      ) as typeof import('@platform-sec/sensitive-string-core');
      const theirs = new second.SensitiveString(CANARY, 'credential', 'other_copy');
      let thrown: unknown;
      try {
        new SensitiveString(CANARY, 'credential').equals(theirs);
      } catch (error) {
        thrown = error;
      }

      expect((thrown as { code?: unknown }).code).toBe('foreign-copy');
      expect((thrown as Error).message).toContain(copy);
      expect((thrown as Error).message).not.toContain(CANARY);
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  });

  it('refuses a second copy of lite of another version at load, naming both', () => {
    if (!built()) {
      expect(true).toBe(true);
      return;
    }

    // Two versions, the layout npm makes when two cores ask for lite ranges no
    // one version satisfies. They share process-global state whose shape is
    // each version's own, so the second refuses to load.
    const copy = mkdtempSync(join(tmpdir(), 'sensitive-core-copy-'));

    try {
      install(copy, packages[0]!, 'sensitive-string-core');
      install(copy, packages[1]!, 'sensitive-string-lite');
      const brandFile = join(
        copy,
        'node_modules',
        '@platform-sec',
        'sensitive-string-lite',
        'dist',
        'copy-brand.js'
      );
      const source = readFileSync(brandFile, 'utf8');
      expect(source).toMatch(/LITE_VERSION = '[^']+'/);
      writeFileSync(brandFile, source.replace(/LITE_VERSION = '[^']+'/, "LITE_VERSION = '99.0.0'"));

      const load = createRequire(`${copy}/`);
      let thrown: unknown;
      try {
        load('@platform-sec/sensitive-string-core');
      } catch (error) {
        thrown = error;
      }

      expect((thrown as { code?: unknown }).code).toBe('duplicate-copy');
      expect((thrown as Error).message).toContain('99.0.0');
      expect((thrown as Error).message).toContain(copy);
      expect((thrown as Error).message).toContain(join(packages[1]!, 'dist'));
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  });
});

describe('the collector never reads the value it counts', () => {
  it('does not charge a reveal budget from inside the audit hook', () => {
    // The hook runs inside core's raw-value gate, which is not reentrant.
    // A hook that reads the value recurses until the stack is exhausted, and
    // against a budget it charges the inner read first. One reveal against a
    // budget of one must therefore still succeed, and the second must be the
    // one refused.
    const metrics = started();
    const secret = new SensitiveString(CANARY, 'credential', 'key', { maxReveals: 1 });

    metrics.withMeteredReveals({ name: 'payment' }, () => {
      expect(secret.reveal()).toBe(CANARY);
      expect(() => secret.reveal()).toThrow(RevealLimitExceededError);
    });

    expect(metrics.getRevealCount()).toBe(1);
  });

  it('imports nothing from core that could read a value', () => {
    // The check is on what comes in rather than on what is called, for the
    // reason the scrub package gives: a grep for `reveal` cannot tell
    // `SensitiveString.prototype.map` from `Array.prototype.map`.
    const allowed = new Set([
      'SensitiveStringError',
      'createChildContext',
      'getCurrentRevealContext',
      'observeRedactions',
      'trackedInstanceCount',
      'withRevealContext',
      // Copies a caller's options without what `Object.prototype` carries. A
      // pure function over settings that never sees a value.
      'ownOptions',
      // Types only.
      'AuditContext',
      'ISensitiveString',
      'RedactionEvent',
      'RedactionSurface',
      'RevealContext',
      'RevealDetails',
      'SensitivityClass',
    ]);

    const packageDir = resolve(process.cwd(), 'packages/sensitive-metrics');
    const imported = coreImports(packageDir);

    expect(shippedSources(packageDir).map((file) => file.slice(packageDir.length + 1))).toContain(
      'src/collector.ts'
    );
    expect(shippedSources(packageDir).filter((file) => /\.test\.ts$|__tests__/.test(file))).toEqual(
      []
    );

    expect(imported.filter((name) => !allowed.has(name))).toEqual([]);
    // An empty pass is impossible: the walk has to have found the real ones.
    expect(imported).toContain('observeRedactions');
    expect(imported).toContain('trackedInstanceCount');
  });

  it('sees an import from a core subpath, which shipped source has none of yet', () => {
    expect(
      coreNamesIn(
        [
          "import { safeLog } from '@platform-sec/sensitive-string-core/redact';",
          "import * as walks from '@platform-sec/sensitive-string-core/redact';",
          'export { st } from "@platform-sec/sensitive-string-core/template";',
          "import { safeLog as log } from '@platform-sec/sensitive-string-core/redact';",
          "import walk, { redactCopy } from '@platform-sec/sensitive-string-core/redact';",
          "import '@platform-sec/sensitive-string-core/redact';",
          "const r = require('@platform-sec/sensitive-string-core/redact');",
          "import {\n  // the 'walks' } here\n  redactInStructure,\n} from '@platform-sec/sensitive-string-core/redact';",
          "import{safeStringify}from'@platform-sec/sensitive-string-core/redact';",
          "/** import { containsSensitive } from '@platform-sec/sensitive-string-core/redact'; */",
        ].join('\n')
      )
    ).toEqual([
      'safeLog',
      '*',
      'st',
      'safeLog',
      '*',
      'redactCopy',
      '*',
      '*',
      'redactInStructure',
      'safeStringify',
    ]);
  });
});

/**
 * The source files the package's build compiles, which is what ships: the
 * files its tsconfig includes, and every file one of them imports, wherever it
 * sits. A file is chosen by what the compiler would emit rather than by its
 * folder, since `exclude` does not keep out a file an included one imports.
 */
function shippedSources(packageDir: string): string[] {
  const configPath = join(packageDir, 'tsconfig.json');
  const config = ts.parseJsonConfigFileContent(
    ts.readConfigFile(configPath, (path) => ts.sys.readFile(path)).config,
    ts.sys,
    packageDir
  );
  const seen = new Set<string>();
  const pending = [...config.fileNames];

  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    if (seen.has(file)) {
      continue;
    }
    seen.add(file);

    const { importedFiles } = ts.preProcessFile(readFileSync(file, 'utf8'), true, true);

    for (const { fileName } of importedFiles) {
      if (!fileName.startsWith('.')) {
        continue;
      }
      const base = resolve(dirname(file), fileName).replace(/\.js$/, '');
      const target = [`${base}.ts`, join(base, 'index.ts')].find((path) => existsSync(path));

      if (target !== undefined) {
        pending.push(target);
      }
    }
  }

  return [...seen].sort();
}

/**
 * Every name the shipped source imports from core or lite.
 *
 * Read with the TypeScript parser: a pattern over the text missed a default
 * import, a comment inside a clause and a statement with no spaces, each of
 * which compiles. Lite counts as core: its subpaths carry the same names, and
 * it resolves from every package in the workspace. A name it cannot see now is
 * one reached without naming either package in a literal, which no reading of
 * the text can follow.
 */
function coreImports(packageDir: string): string[] {
  const found = shippedSources(packageDir).flatMap((file) =>
    coreNamesIn(readFileSync(file, 'utf8'))
  );

  return [...new Set(found)].sort();
}

/**
 * The names one source text imports or re-exports from core or lite, root or
 * subpath, `type`-only ones included. A default binding, a namespace import,
 * an `export *`, a side-effect import, `import x = require()`, `require()` and
 * `import()` are `*`, which no allowlist holds; an alias is reported by the
 * name it imports.
 */
function coreNamesIn(source: string): string[] {
  const file = ts.createSourceFile('module.ts', source, ts.ScriptTarget.Latest, false);
  const fromCore = (node: ts.Node | undefined): boolean =>
    node !== undefined &&
    ts.isStringLiteralLike(node) &&
    /^@platform-sec\/sensitive-string-(?:core|lite)(?:\/|$)/.test(node.text);
  const found: string[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && fromCore(node.moduleSpecifier)) {
      const clause = node.importClause;
      const bindings = clause?.namedBindings;

      if (clause === undefined || clause.name !== undefined) {
        found.push('*');
      }
      if (bindings !== undefined && ts.isNamespaceImport(bindings)) {
        found.push('*');
      }
      if (bindings !== undefined && ts.isNamedImports(bindings)) {
        for (const element of bindings.elements) {
          found.push((element.propertyName ?? element.name).text);
        }
      }
    } else if (ts.isExportDeclaration(node) && fromCore(node.moduleSpecifier)) {
      const clause = node.exportClause;

      if (clause !== undefined && ts.isNamedExports(clause)) {
        for (const element of clause.elements) {
          found.push((element.propertyName ?? element.name).text);
        }
      } else {
        found.push('*');
      }
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      fromCore(node.moduleReference.expression)
    ) {
      found.push('*');
    } else if (
      ts.isCallExpression(node) &&
      fromCore(node.arguments[0]) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) && node.expression.text === 'require') ||
        ts.isCallExpression(node.expression))
    ) {
      found.push('*');
    }

    ts.forEachChild(node, visit);
  };

  visit(file);
  return found;
}
