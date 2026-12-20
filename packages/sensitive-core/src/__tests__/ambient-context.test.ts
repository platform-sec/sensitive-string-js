/**
 * Where the ambient reveal context is read, and where it is not.
 *
 * `SensitiveString` fills a missing context from the store `withRevealContext()`
 * sets, in every member and in the `/worker`, `/wrap` and `/template`
 * functions that take one. The base class
 * `Sensitive`, and so every class `createSensitive()` makes, reads only the
 * context it is given. These tests pin both sides, member by member, and pin
 * the module boundary that keeps it so: only the facade's modules import the
 * ambient store.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { onlyReexports, runtimeImports } from './module-imports.js';
import {
  getPolicy,
  registerPolicy,
  SensitiveString,
  withRevealContext,
  type RevealContext,
  type RevealDetails,
  type SensitivityClass,
  type SensitivityPolicy,
} from '../index.js';
import { st } from '../entry/template.js';
import { fromWorkerPayload, toWorkerPayload, UnauditedWorkerError } from '../entry/worker.js';
import { unwrapSensitiveByPath } from '../entry/wrap.js';
import {
  createSensitive,
  defineGuard,
  renewGuard,
  guardsOf,
  type Sensitive,
} from '@platform-sec/sensitive-string-lite';
import { templateFor } from '@platform-sec/sensitive-string-lite/template';
import { workerFor } from '@platform-sec/sensitive-string-lite/worker';
// The forms that require the context, from lite: core's `/worker` and `/wrap`
// have the facade's functions under these names.
import { toWorkerPayload as toWorkerPayloadExplicit } from '../../../sensitive-lite/src/worker.js';
import { unwrapSensitiveByPath as unwrapExplicit } from '../../../sensitive-lite/src/wrap.js';
// The operations as functions of a value, which a class from createSensitive()
// has in place of the members.
import * as hashing from '../../../sensitive-lite/src/hashing.js';
import * as masking from '../../../sensitive-lite/src/masking.js';
import * as regex from '../../../sensitive-lite/src/regex.js';
import * as strings from '../../../sensitive-lite/src/strings.js';
import { resetPolicies } from '../testing.js';

const CANARY = 'LEAKED_SECRET_ambient_c41e07';

type Value = Sensitive<SensitivityClass>;

interface Seen {
  readonly policy: (RevealContext | null)[];
  readonly audit: { operation: string; context: unknown }[];
}

function recorder(): { seen: Seen; policy: SensitivityPolicy; context: RevealContext } {
  const seen: Seen = { policy: [], audit: [] };
  const policy: SensitivityPolicy = {
    ...getPolicy('sensitive'),
    checkRevealAllowed(ctx) {
      seen.policy.push(ctx);
    },
  };
  const context: RevealContext = {
    name: 'ambient',
    auditReveal(_value, details: RevealDetails, ctx) {
      seen.audit.push({ operation: details.operation, context: ctx });
    },
  };
  return { seen, policy, context };
}

type Call = (value: Value, ctx: RevealContext | undefined) => unknown;

/** One call for both columns, for a member the base kept. */
const both = (call: Call) => ({ facade: call, lite: call });

/**
 * Every member of `SensitiveString` that runs the gate, each called with the
 * context given, beside the same read on a value of a class from
 * `createSensitive()`: the base's own member where the base kept one, and the
 * operation's function form where the member moved out of the base. The test
 * below checks this table against the facade's prototype, so a member added
 * there needs a row here.
 */
const GATED: Record<string, { readonly facade: Call; readonly lite: Call }> = {
  reveal: both((v, c) => v.reveal(c)),
  revealBytes: both((v, c) => v.revealBytes(c)),
  serialize: both((v, c) => v.serialize(c)),
  equals: both((v, c) => v.equals('other', c)),
  mask: {
    facade: (v, c) => (v as SensitiveString).mask({}, c),
    lite: (v, c) => masking.mask(v, {}, c),
  },
  hash: {
    facade: (v, c) => (v as SensitiveString).hash('sha256', {}, c),
    lite: (v, c) => hashing.hash(v, 'sha256', {}, c),
  },
  hmac: {
    facade: (v, c) => (v as SensitiveString).hmac('sha256', 'k'.repeat(32), {}, c),
    lite: (v, c) => hashing.hmac(v, 'sha256', 'k'.repeat(32), {}, c),
  },
  concat: {
    facade: (v, c) => (v as SensitiveString).concat('-tail', c),
    lite: (v, c) => strings.concat(v, '-tail', c),
  },
  map: {
    facade: (v, c) => (v as SensitiveString).map((s) => s, c),
    lite: (v, c) => strings.map(v, (s) => s, c),
  },
  reclassify: {
    facade: (v, c) => (v as SensitiveString).reclassify('credential', undefined, c),
    lite: (v, c) => strings.reclassify(v, 'credential', undefined, c),
  },
  substring: {
    facade: (v, c) => (v as SensitiveString).substring(0, 4, c),
    lite: (v, c) => strings.substring(v, 0, 4, c),
  },
  slice: {
    facade: (v, c) => (v as SensitiveString).slice(0, 4, c),
    lite: (v, c) => strings.slice(v, 0, 4, c),
  },
  trim: { facade: (v, c) => (v as SensitiveString).trim(c), lite: (v, c) => strings.trim(v, c) },
  trimStart: {
    facade: (v, c) => (v as SensitiveString).trimStart(c),
    lite: (v, c) => strings.trimStart(v, c),
  },
  trimEnd: {
    facade: (v, c) => (v as SensitiveString).trimEnd(c),
    lite: (v, c) => strings.trimEnd(v, c),
  },
  toLowerCase: {
    facade: (v, c) => (v as SensitiveString).toLowerCase(c),
    lite: (v, c) => strings.toLowerCase(v, c),
  },
  toUpperCase: {
    facade: (v, c) => (v as SensitiveString).toUpperCase(c),
    lite: (v, c) => strings.toUpperCase(v, c),
  },
  padStart: {
    facade: (v, c) => (v as SensitiveString).padStart(64, '*', c),
    lite: (v, c) => strings.padStart(v, 64, '*', c),
  },
  padEnd: {
    facade: (v, c) => (v as SensitiveString).padEnd(64, '*', c),
    lite: (v, c) => strings.padEnd(v, 64, '*', c),
  },
  charAt: {
    facade: (v, c) => (v as SensitiveString).charAt(0, c),
    lite: (v, c) => strings.charAt(v, 0, c),
  },
  at: { facade: (v, c) => (v as SensitiveString).at(0, c), lite: (v, c) => strings.at(v, 0, c) },
  startsWith: {
    facade: (v, c) => (v as SensitiveString).startsWith('LEAKED', undefined, c),
    lite: (v, c) => strings.startsWith(v, 'LEAKED', undefined, c),
  },
  endsWith: {
    facade: (v, c) => (v as SensitiveString).endsWith('07', undefined, c),
    lite: (v, c) => strings.endsWith(v, '07', undefined, c),
  },
  includes: {
    facade: (v, c) => (v as SensitiveString).includes('SECRET', undefined, c),
    lite: (v, c) => strings.includes(v, 'SECRET', undefined, c),
  },
  indexOf: {
    facade: (v, c) => (v as SensitiveString).indexOf('SECRET', undefined, c),
    lite: (v, c) => strings.indexOf(v, 'SECRET', undefined, c),
  },
  lastIndexOf: {
    facade: (v, c) => (v as SensitiveString).lastIndexOf('_', undefined, c),
    lite: (v, c) => strings.lastIndexOf(v, '_', undefined, c),
  },
  test: {
    facade: (v, c) => (v as SensitiveString).test(/SECRET/, c),
    lite: (v, c) => regex.testPattern(v, /SECRET/, c),
  },
  search: {
    facade: (v, c) => (v as SensitiveString).search(/SECRET/, c),
    lite: (v, c) => regex.searchPattern(v, /SECRET/, c),
  },
  match: {
    facade: (v, c) => (v as SensitiveString).match(/SECRET/, c),
    lite: (v, c) => regex.matchPattern(v, /SECRET/, c),
  },
  matchGroups: {
    facade: (v, c) => (v as SensitiveString).matchGroups(/(?<word>SECRET)/, c),
    lite: (v, c) => regex.matchGroups(v, /(?<word>SECRET)/, c),
  },
  matchAll: {
    facade: (v, c) => [...(v as SensitiveString).matchAll(/_/g, c)],
    lite: (v, c) => [...regex.matchAll(v, /_/g, c)],
  },
  split: {
    facade: (v, c) => (v as SensitiveString).split('_', undefined, c),
    lite: (v, c) => strings.split(v, '_', undefined, c),
  },
  replace: {
    facade: (v, c) => (v as SensitiveString).replace('SECRET', 'X', c),
    lite: (v, c) => strings.replace(v, 'SECRET', 'X', c),
  },
  replaceAll: {
    facade: (v, c) => (v as SensitiveString).replaceAll('_', '-', c),
    lite: (v, c) => strings.replaceAll(v, '_', '-', c),
  },
};

/** Facade members that take no context, or one that is not the gate's. */
const NOT_GATED = new Set([
  'constructor',
  'revealsRemaining',
  'isExhausted',
  'expiresAt',
  'isExpired',
  'ttlRemaining',
  'isRenewable',
  'renewalCount',
  'renew',
  'revoke',
  'isRevoked',
  'revocationReason',
  'revokedAt',
  'clear',
  '__devInfo',
  'isSealed',
]);

afterEach(() => {
  resetPolicies();
});

describe('SensitiveString fills a missing context from the ambient one', () => {
  it('overrides every gated member, and the table covers each', () => {
    const own = Object.getOwnPropertyNames(SensitiveString.prototype).filter(
      (name) => !NOT_GATED.has(name)
    );

    expect(own.sort()).toEqual(Object.keys(GATED).sort());
  });

  it.each(Object.keys(GATED))('%s reads under the ambient context when given none', (name) => {
    const { seen, policy, context } = recorder();
    registerPolicy(policy, { overwrite: true });
    const value = new SensitiveString(CANARY, 'sensitive', 'facade');

    withRevealContext(context, () => GATED[name]!.facade(value, undefined));

    expect(seen.policy.length).toBeGreaterThan(0);
    expect(seen.policy.every((ctx) => ctx === context)).toBe(true);
    expect(seen.audit.every((entry) => entry.context === context)).toBe(true);
    expect(seen.audit.length).toBe(name === 'equals' ? 0 : 1);
  });

  it.each(Object.keys(GATED))('%s prefers the context it is given', (name) => {
    const { seen, policy, context } = recorder();
    registerPolicy(policy, { overwrite: true });
    const value = new SensitiveString(CANARY, 'sensitive', 'facade');
    const given: RevealContext = { name: 'given' };

    withRevealContext(context, () => GATED[name]!.facade(value, given));

    expect(seen.policy.length).toBeGreaterThan(0);
    expect(seen.policy.every((ctx) => ctx === given)).toBe(true);
    expect(seen.audit).toEqual([]);
  });

  it('audits clear(), revoke() and renew() under the ambient context', () => {
    const { seen, policy, context } = recorder();
    registerPolicy({ ...policy, allowRenewal: true }, { overwrite: true });
    const cleared = new SensitiveString(CANARY, 'sensitive', 'cleared');
    const revoked = new SensitiveString(CANARY, 'sensitive', 'revoked');
    const renewed = new SensitiveString(CANARY, 'sensitive', 'renewed', {
      ttl: 60_000,
      allowRenewal: true,
    });

    withRevealContext(context, () => {
      cleared.clear();
      revoked.revoke('rotated');
      renewed.renew(1_000);
    });

    expect(seen.audit.map((entry) => entry.operation)).toEqual(['clear', 'revoke', 'renew']);
    expect(seen.audit.every((entry) => entry.context === context)).toBe(true);
    expect(seen.policy).toEqual([context]);
  });
});

describe('a class from createSensitive() reads only the context it is given', () => {
  function bound(policy: SensitivityPolicy) {
    return createSensitive({ policies: { sensitive: policy } });
  }

  it.each(Object.keys(GATED))('%s reads under no context inside withRevealContext()', (name) => {
    const { seen, policy, context } = recorder();
    const Bound = bound(policy);
    const value = new Bound(CANARY, 'sensitive', 'lite');

    withRevealContext(context, () => GATED[name]!.lite(value, undefined));

    expect(seen.policy.length).toBeGreaterThan(0);
    expect(seen.policy.every((ctx) => ctx === null)).toBe(true);
    expect(seen.audit).toEqual([]);
  });

  it('clears under no context, and the audit hook it is given is the one called', () => {
    const { seen, policy, context } = recorder();
    const Bound = bound(policy);
    const quiet = new Bound(CANARY, 'sensitive', 'quiet');
    const told = new Bound(CANARY, 'sensitive', 'told');

    withRevealContext(context, () => {
      quiet.clear(undefined);
      told.clear(context);
    });

    expect(seen.audit).toEqual([{ operation: 'clear', context }]);
  });

  it('renews a guard under the context renewGuard() is given, for either class', () => {
    const { seen, policy, context } = recorder();
    registerPolicy(policy, { overwrite: true });
    const lease = defineGuard('custom', 'lease', () => ({
      check() {},
      planRenewal: () => ({
        details: {
          operation: 'renew' as const,
          previousExpiresAt: new Date(0).toISOString(),
          expiresAt: new Date(1).toISOString(),
          renewalCount: 1,
        },
        commit() {},
      }),
    }));
    const Bound = bound(policy);
    const values = [
      new Bound(CANARY, 'sensitive', 'lite', { guards: [lease] }),
      new SensitiveString(CANARY, 'sensitive', 'facade', { guards: [lease] }),
    ];

    withRevealContext(context, () => {
      for (const value of values) {
        const guard = guardsOf(value).find((entry) => entry.guard.kind === 'lease')!.guard;
        renewGuard(value, guard, 1, undefined);
      }
    });

    // renewGuard() is the base's: it takes what it is given, on a facade value
    // too, where the facade's own renew() fills.
    expect(seen.policy).toEqual([null, null]);
    expect(seen.audit).toEqual([]);
  });

  it('builds a template under the context in its options, not the ambient one', () => {
    const { seen, policy, context } = recorder();
    const Bound = bound(policy);
    const value = new Bound(CANARY, 'sensitive', 'lite');

    const result = withRevealContext(
      context,
      () => templateFor(Bound)({ ctx: undefined })`token=${value}`
    );

    expect(String(result)).not.toContain(CANARY);
    expect(seen.policy).toEqual([null]);
    expect(seen.audit).toEqual([]);
  });

  it('builds the facade template under the ambient context', () => {
    const { seen, policy, context } = recorder();
    registerPolicy(policy, { overwrite: true });
    const value = new SensitiveString(CANARY, 'sensitive', 'facade');

    const result = withRevealContext(context, () => st`token=${value}`);

    expect(String(result)).not.toContain(CANARY);
    expect(seen.policy).toEqual([context]);
    expect(seen.audit).toEqual([{ operation: 'reveal', context }]);
  });
});

describe("core's functions fill the context; the forms that require it do not", () => {
  it('toWorkerPayload() carries the ambient context; its explicit form carries none', () => {
    const { seen, policy, context } = recorder();
    const Bound = createSensitive({ policies: { sensitive: policy } });
    const value = new Bound(CANARY, 'sensitive', 'lite');

    const filled = withRevealContext(context, () => toWorkerPayload({ token: value }));
    const explicit = withRevealContext(context, () =>
      toWorkerPayloadExplicit({ token: value }, { context: undefined })
    );

    expect(filled.context?.name).toBe('ambient');
    expect(filled.audited).toBe(true);
    expect(explicit.context).toBeUndefined();
    expect(explicit.audited).toBe(false);
    expect(seen.policy).toEqual([context, null]);
    expect(seen.audit).toEqual([{ operation: 'worker-handoff', context }]);
  });

  it("fromWorkerPayload() forwards the ambient hook; workerFor()'s receiver does not", () => {
    const { seen, context } = recorder();
    const Bound = createSensitive();
    const audited = (): unknown =>
      toWorkerPayload({ token: new SensitiveString(CANARY, 'sensitive') }, { context });
    seen.audit.length = 0;

    const received = withRevealContext(context, () =>
      fromWorkerPayload<{ token: SensitiveString<SensitivityClass> }>(audited())
    );

    expect(() =>
      withRevealContext(context, () => workerFor(Bound).fromWorkerPayload(audited()))
    ).toThrow(UnauditedWorkerError);

    seen.audit.length = 0;
    received.values.token.reveal(received.context);
    expect(seen.audit).toEqual([{ operation: 'reveal', context: received.context }]);
  });

  it('unwrapSensitiveByPath() reveals under the ambient context; its explicit form under none', () => {
    const { seen, policy, context } = recorder();
    const Bound = createSensitive({ policies: { sensitive: policy } });
    const wrapped = { token: new Bound(CANARY, 'sensitive', 'lite') };

    const filled = withRevealContext(context, () =>
      unwrapSensitiveByPath(wrapped, { token: 'sensitive' })
    );
    const explicit = withRevealContext(context, () =>
      unwrapExplicit(wrapped, { token: 'sensitive' }, undefined)
    );

    expect([filled.token, explicit.token]).toEqual([CANARY, CANARY]);
    expect(seen.policy).toEqual([context, null]);
    expect(seen.audit).toEqual([{ operation: 'reveal', context }]);
  });
});

describe('only the facade reaches the ambient store', () => {
  const SRC = join(__dirname, '..');
  const LITE_SRC = join(__dirname, '../../../sensitive-lite/src');

  /** The facade's modules: the class, its functions, the store, and the root. */
  const FACADE = new Set([
    'facade.ts',
    'facade-functions.ts',
    'facade-template.ts',
    'facade-wrap.ts',
    'facade-worker.ts',
    'context.ts',
    'index.ts',
  ]);

  /**
   * Every source module under `dir`, subdirectories included, as a path
   * relative to it: a module in a new folder is checked like any other. Tests,
   * benchmarks and declarations are not modules the package runs.
   */
  const sourcesIn = (dir: string, prefix = ''): string[] =>
    readdirSync(join(dir, prefix), { withFileTypes: true }).flatMap((entry) => {
      const path = prefix === '' ? entry.name : `${prefix}/${entry.name}`;

      if (entry.isDirectory()) {
        return ['__tests__', '__benchmarks__', 'node_modules'].includes(entry.name)
          ? []
          : sourcesIn(dir, path);
      }
      return entry.name.endsWith('.ts') &&
        !entry.name.endsWith('.test.ts') &&
        !entry.name.endsWith('.d.ts')
        ? [path]
        : [];
    });

  /**
   * The absolute source path a relative specifier names from `file`, however
   * it is spelled (`./entry/../context.js` and `./context` are `context.ts`),
   * and undefined for a package name or a builtin.
   */
  const resolveFrom = (file: string, specifier: string): string | undefined =>
    specifier.startsWith('.')
      ? resolve(dirname(file), specifier).replace(/(?:\.js)?$/, '.ts')
      : undefined;

  /** Every module of the lite package, its subpath entries included. */
  const liteModules = sourcesIn(LITE_SRC);
  const coreModules = sourcesIn(SRC);

  /** The key of the `Symbol.for` global that holds the store. */
  const STORE_KEY = 'reveal-context-storage';

  it('finds the imports it is meant to find', () => {
    expect(runtimeImports(readFileSync(join(SRC, 'facade.ts'), 'utf8'))).toContain('./context.js');
    expect(runtimeImports(readFileSync(join(SRC, 'facade.ts'), 'utf8'))).toContain(
      '@platform-sec/sensitive-string-lite'
    );
    expect(runtimeImports(readFileSync(join(LITE_SRC, 'worker.ts'), 'utf8'))).toContain(
      './sensitive-string.js'
    );
    expect(runtimeImports("import type { A } from './a.js';\nimport { B } from './b.js';")).toEqual(
      ['./b.js']
    );
    expect(runtimeImports('import { C } from "./c.js";\nawait import("./d.js", {});')).toEqual([
      './c.js',
      './d.js',
    ]);
    expect(
      runtimeImports("require('./e.js');\ncreateRequire(__filename)('node:async_hooks');")
    ).toEqual(['./e.js', 'node:async_hooks']);
    expect(
      runtimeImports(
        "import {\n  // the 'ambient' one\n  a,\n} from './f.js';\n  import{b}from'./g';\n/** import { c } from './h.js'; */"
      )
    ).toEqual(['./f.js', './g']);
    expect(resolveFrom(join(SRC, 'facade-template.ts'), './entry/../context.js')).toBe(
      join(SRC, 'context.ts')
    );
    expect(liteModules).toContain('sensitive-string.ts');
    expect(liteModules).toContain('entry/worker.ts');
    expect(coreModules).toContain('entry/worker.ts');
    expect(readFileSync(join(SRC, 'context.ts'), 'utf8')).toContain(`'${STORE_KEY}'`);
  });

  const facadePaths = [...FACADE].map((file) => join(SRC, file));

  it.each(coreModules.filter((file) => !FACADE.has(file) && !file.startsWith('entry/')))(
    '%s imports none of the facade modules',
    (file) => {
      const path = join(SRC, file);
      const imports = runtimeImports(readFileSync(path, 'utf8'));

      expect(
        imports.filter((specifier) => facadePaths.includes(resolveFrom(path, specifier) ?? ''))
      ).toEqual([]);
      expect(imports).not.toContain('node:async_hooks');
      expect(
        imports.filter((specifier) => specifier.startsWith('@platform-sec/sensitive-string-core'))
      ).toEqual([]);
    }
  );

  // The facade's modules may import one another, so the check above does not
  // reach between them. Of them, only these read the store: the brand check
  // and the template tags take no context, and a facade module that started
  // reading the ambient one would pass every other assertion here.
  const STORE_READERS = [
    'context.ts',
    'facade-worker.ts',
    'facade-wrap.ts',
    'facade.ts',
    'index.ts',
  ];

  // A module reaches the store through an import that resolves to
  // `context.ts`, to the root, which re-exports it, or to `global-state.ts`,
  // whose `Symbol.for` singleton holds it; through the package's own name; or
  // by reading that global itself, which its key gives away. A key built at
  // runtime is the one way left, and no reading of the source can follow it.
  const storePaths = ['context.ts', 'index.ts', 'global-state.ts'].map((file) => join(SRC, file));
  const reachesStore = (file: string): boolean => {
    const path = join(SRC, file);
    const source = readFileSync(path, 'utf8');

    return (
      source.includes(STORE_KEY) ||
      runtimeImports(source).some(
        (specifier) =>
          storePaths.includes(resolveFrom(path, specifier) ?? '') ||
          specifier === 'node:async_hooks' ||
          specifier === '@platform-sec/sensitive-string-core' ||
          specifier.startsWith('@platform-sec/sensitive-string-core/')
      )
    );
  };

  it('only the facade modules that fill a context reach the store', () => {
    expect(coreModules.filter(reachesStore).sort()).toEqual(STORE_READERS);
  });

  // A subpath entry only re-exports: lite's names, or the facade's functions
  // made for SensitiveString. It may not reach the store or the class itself,
  // since a subpath that loaded `context.js` would read the ambient context
  // outside the modules listed above, and it runs no code of its own.
  const entryFacade = ['facade-template.ts', 'facade-wrap.ts', 'facade-worker.ts'].map((file) =>
    join(SRC, file)
  );

  it('finds the subpath entries it checks', () => {
    expect(coreModules).toContain('entry/worker.ts');
    expect(runtimeImports(readFileSync(join(SRC, 'entry/worker.ts'), 'utf8'))).toContain(
      '../facade-worker.js'
    );
    expect(onlyReexports("export { a } from './a.js';\nexport type { B } from './b.js';")).toBe(
      true
    );
    expect(onlyReexports("export { a } from './a.js';\nconst b = 1;")).toBe(false);
  });

  it.each(coreModules.filter((file) => file.startsWith('entry/')))(
    '%s re-exports lite or a facade function module, and nothing else',
    (file) => {
      const path = join(SRC, file);
      const source = readFileSync(path, 'utf8');
      const other = runtimeImports(source).filter(
        (specifier) =>
          !entryFacade.includes(resolveFrom(path, specifier) ?? '') &&
          !/^@platform-sec\/sensitive-string-lite(\/[a-z-]+)?$/.test(specifier)
      );

      expect(other).toEqual([]);
      expect(onlyReexports(source)).toBe(true);
    }
  );

  // The lite package is the base and everything built on it: none of it may
  // load the facade, the store, or anything outside its own source.
  it.each(liteModules)('lite %s stays inside the lite package', (file) => {
    const path = join(LITE_SRC, file);
    const source = readFileSync(path, 'utf8');
    const imports = runtimeImports(source);

    for (const specifier of imports) {
      const target = resolveFrom(path, specifier);

      if (target !== undefined) {
        expect(target.startsWith(`${LITE_SRC}/`)).toBe(true);
      } else {
        expect(specifier).toMatch(/^node:/);
      }
    }
    expect(imports).not.toContain('node:async_hooks');
    expect(source).not.toContain(STORE_KEY);
  });
});

describe('a missing context is stated, not assumed, at runtime too', () => {
  it("refuses templateFor()'s direct form and options without ctx", () => {
    const tag = templateFor(createSensitive()) as unknown as (...args: unknown[]) => unknown;

    expect(() => tag(Object.assign(['a'], { raw: ['a'] }))).toThrow(/only its configured form/);
    expect(() => tag({ label: 'x' })).toThrow(/options need ctx/);
    expect(typeof tag({ ctx: undefined })).toBe('function');
  });

  it('reads a SensitiveString in the explicit unwrap under the context given, not the ambient one', () => {
    const records: unknown[] = [];
    const ambient: RevealContext = { name: 'ambient', auditReveal: () => records.push('ambient') };
    const value = new SensitiveString(CANARY, 'sensitive', 'token');

    const result = withRevealContext(ambient, () =>
      unwrapExplicit(
        { token: value, list: [value] },
        { token: 'sensitive', list: 'sensitive' },
        undefined
      )
    );

    expect(result).toEqual({ token: CANARY, list: [CANARY] });
    expect(records).toEqual([]);
  });
});
