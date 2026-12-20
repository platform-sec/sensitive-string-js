import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { findCoreImports } from '../testing.js';

/**
 * Invariant 12: nothing in these packages reveals.
 *
 * The import surface is what makes that checkable. A grep for `reveal` cannot
 * tell `SensitiveString.prototype.map` from `Array.prototype.map`, and a
 * scrubbing package that reaches a raw value has inverted its own purpose, so
 * the check is on what comes in rather than on what is called.
 *
 * `SensitivityClass` is the only type on the list; the rest are the four
 * values the walk needs, and `ownOptions`, which copies a caller's options
 * object without what `Object.prototype` carries. It is a pure function over
 * settings and never sees a value. `containsRedactionMarker` tests a string for
 * the markers the registered and bound policies render, so a stringified value
 * in a custom marker's shape is counted; it reads no value either. A new name here is a deliberate decision
 * and this test is where it gets made.
 */
const ALLOWED = new Set([
  'SensitiveString',
  'redactCopy',
  'containsSensitive',
  'sensitiveClassesIn',
  'SensitivityClass',
  'ownOptions',
  'containsRedactionMarker',
]);

const PACKAGES = ['sensitive-scrub', 'sensitive-sentry', 'sensitive-bugsnag', 'sensitive-rollbar'];

/**
 * The `packages` directory.
 *
 * Resolved from the working directory rather than from `import.meta.url`,
 * because the repository program type-checks these files against a
 * `NodeNext`/CommonJS-capable target where `import.meta` is not available.
 * Vitest runs from the repository root.
 */
const packagesDir = resolve(process.cwd(), 'packages');

describe('core import surface', () => {
  for (const name of PACKAGES) {
    // TEST-SCRUB-IMPORTS
    it(`${name} imports only what the invariant allows`, () => {
      const imports = findCoreImports(`${packagesDir}/${name}/src`);
      const offending = imports.filter((entry) => !ALLOWED.has(entry.name));

      expect(
        offending.map((entry) => `${entry.file}: ${entry.name}`),
        'a name outside the allowed set reached shipped source'
      ).toEqual([]);
    });
  }

  it('actually finds the imports it is checking, so an empty pass is impossible', () => {
    const imports = findCoreImports(`${packagesDir}/sensitive-scrub/src`);

    expect(imports.map((entry) => entry.name)).toContain('redactCopy');
    expect(imports.map((entry) => entry.name)).toContain('SensitiveString');
  });

  it('sees named, default, namespace, side-effect, re-exported, required and dynamic imports, spaced or not', () => {
    const dir = mkdtempSync(join(tmpdir(), 'scrub-imports-'));

    try {
      writeFileSync(
        join(dir, 'walk.ts'),
        [
          "import { safeLog } from '@platform-sec/sensitive-string-core/redact';",
          'import type { RevealContext } from "@platform-sec/sensitive-string-core";',
          "import * as walks from '@platform-sec/sensitive-string-core/redact';",
          "export { redactInStructure } from '@platform-sec/sensitive-string-core/redact';",
          "export * from '@platform-sec/sensitive-string-core/wrap';",
          "const later = import('@platform-sec/sensitive-string-core/worker');",
          "import walks, { redactCopy } from '@platform-sec/sensitive-string-core/redact';",
          "import '@platform-sec/sensitive-string-core/redact';",
          "const required = require('@platform-sec/sensitive-string-core/redact');",
          "import legacy = require('@platform-sec/sensitive-string-core');",
          "import {\n  // the 'walks' } here\n  sensitiveClassesIn,\n} from '@platform-sec/sensitive-string-core/redact';",
          "import{safeStringify}from'@platform-sec/sensitive-string-core/redact';",
          "import'@platform-sec/sensitive-string-core/wrap';",
          "const made = createRequire(__filename)('@platform-sec/sensitive-string-core/redact');",
          "import { safeLog as liteLog } from '@platform-sec/sensitive-string-lite/redact';",
        ].join('\n')
      );

      expect(findCoreImports(dir).map((entry) => entry.name)).toEqual([
        'safeLog',
        'RevealContext',
        '*',
        'redactInStructure',
        '*',
        '*',
        '*',
        'redactCopy',
        '*',
        '*',
        '*',
        'sensitiveClassesIn',
        'safeStringify',
        '*',
        '*',
        'safeLog',
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reads a run of block comments in a clause in linear time', () => {
    const dir = mkdtempSync(join(tmpdir(), 'scrub-imports-'));

    try {
      // Each `*` + `/` + `/` + `*` could end one comment and open the next, or
      // sit inside one comment that runs on. A pattern that allows both took
      // 0.8 s at 26 of them and 53 s at 30, so the budget fails it plainly
      // while the linear pattern takes well under a millisecond. The file
      // holds nothing else, so the pattern has to fail on it, which is the
      // case that backtracks: a later import gave the lazy body a match.
      writeFileSync(
        join(dir, 'comments.ts'),
        `import{/*${'*//*'.repeat(30)}*/}x '@platform-sec/sensitive-string-core';\n`
      );

      const started = performance.now();
      const names = findCoreImports(dir).map((entry) => entry.name);
      const elapsed = performance.now() - started;

      expect(names).toEqual([]);
      expect(elapsed).toBeLessThan(1000);

      // Each comment still ends at its own first `*` + `/`, whatever it holds.
      rmSync(join(dir, 'comments.ts'));
      writeFileSync(
        join(dir, 'clause.ts'),
        "import { /* a */ safeLog, /***/ redactCopy /* *\\/ */ } from '@platform-sec/sensitive-string-core';\n"
      );

      expect(findCoreImports(dir).map((entry) => entry.name)).toEqual(['safeLog', 'redactCopy']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('skips tests, which may import what shipped source may not', () => {
    const imports = findCoreImports(`${packagesDir}/sensitive-sentry/src`);

    // The Sentry suite imports redactInStructure to pin how it corrupts a
    // shared reference. That is a test doing its job and reaches no artifact.
    expect(imports.map((entry) => entry.name)).not.toContain('redactInStructure');
  });
});
