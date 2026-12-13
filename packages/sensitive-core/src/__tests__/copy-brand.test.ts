/**
 * The copy brand: a copy of lite of another version is refused at load, and a
 * value of another copy, or of another evaluation of this one, is refused at
 * use rather than taken for a plain object.
 *
 * A second evaluation of lite's sources stands in for a second copy: the
 * classes it defines fail each other's brand checks exactly as two
 * installations' do. The second-installation cases at load run against the
 * built packages in `sensitive-metrics`' duplicate-install tests.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import * as lite from '@platform-sec/sensitive-string-lite';
import {
  concat,
  reclassify,
  startsWith,
  substring,
} from '@platform-sec/sensitive-string-lite/strings';
import { hash, hmac } from '@platform-sec/sensitive-string-lite/hash';
import { mask } from '@platform-sec/sensitive-string-lite/mask';
import { templateFor } from '@platform-sec/sensitive-string-lite/template';
import { toWorkerPayload } from '../../../sensitive-lite/src/worker.js';
import {
  checkSensitiveFieldsWrapped,
  unwrapSensitiveByPath,
  validateSensitiveFieldConfig,
  wrapFor,
} from '@platform-sec/sensitive-string-lite/wrap';
import { isSealed } from '@platform-sec/sensitive-string-lite/sealing';
import { isExpired } from '@platform-sec/sensitive-string-lite/ttl';
import { isRevoked } from '@platform-sec/sensitive-string-lite/revocation';
import { revealsRemaining } from '@platform-sec/sensitive-string-lite/budget';
import {
  containsSensitive,
  redactCopy,
  redactInStructure,
  sensitiveClassesIn,
  UNREADABLE,
} from '@platform-sec/sensitive-string-lite/redact';
import { COPY_KEY, LITE_VERSION } from '../../../sensitive-lite/src/copy-brand.js';
import type { RevealContext } from '../index.js';

const CANARY = 'LEAKED_SECRET_copy_5e21a7';
const KEY = 'k'.repeat(32);

type Lite = typeof lite;

/** A second evaluation of lite's sources, whose class is not this file's. */
async function reevaluate(): Promise<Lite> {
  vi.resetModules();
  return await import('@platform-sec/sensitive-string-lite');
}

afterEach(() => {
  vi.resetModules();
});

describe('at load', () => {
  it('loads the same file evaluated again, counting the evaluation', async () => {
    const before = new lite.Sensitive(CANARY, 'sensitive');
    const other = await reevaluate();
    const after = new other.Sensitive(CANARY, 'sensitive');
    const brand = (value: object) =>
      (value as { [COPY_KEY]: { path: string; version: string; evaluation: number } })[COPY_KEY];

    expect(other.Sensitive).not.toBe(lite.Sensitive);
    expect(brand(after).path).toBe(brand(before).path);
    expect(brand(after).version).toBe(LITE_VERSION);
    expect(brand(after).evaluation).toBeGreaterThan(brand(before).evaluation);
  });

  it('loads a copy of the same version at another path, as a bundler emits one', async () => {
    const globals = globalThis as unknown as Record<symbol, unknown>;
    const first = globals[COPY_KEY];

    Object.defineProperty(globals, COPY_KEY, {
      value: { path: '/chunks/route.js', version: LITE_VERSION, evaluations: 4 },
      configurable: true,
    });

    try {
      vi.resetModules();
      const other = await import('@platform-sec/sensitive-string-lite');
      const value = new other.Sensitive(CANARY, 'credential', 'route');
      const brand = (value as unknown as { [COPY_KEY]: { evaluation: number } })[COPY_KEY];

      expect(brand.evaluation).toBe(5);
      expect(() =>
        new lite.Sensitive(CANARY, 'credential').equals(value, { name: 'copy' })
      ).toThrow(
        /^equals: the value was made by another evaluation of .*\(evaluation 5; this is \d\)/
      );
    } finally {
      Object.defineProperty(globals, COPY_KEY, { value: first, configurable: true });
    }
  });

  it('refuses a copy of another version, naming both, and leaves the first in place', async () => {
    const globals = globalThis as unknown as Record<symbol, unknown>;
    const first = globals[COPY_KEY];

    Object.defineProperty(globals, COPY_KEY, {
      value: { path: '/elsewhere/sensitive-string.js', version: '9.9.9', evaluations: 1 },
      configurable: true,
    });

    try {
      vi.resetModules();
      const loading = import('@platform-sec/sensitive-string-lite');

      await expect(loading).rejects.toMatchObject({
        name: 'DuplicateCopyError',
        code: 'duplicate-copy',
        loaded: { path: '/elsewhere/sensitive-string.js', version: '9.9.9' },
        loading: { version: LITE_VERSION },
      });
      await expect(loading).rejects.toThrow(/9\.9\.9 at \/elsewhere\/sensitive-string\.js/);
      await expect(loading).rejects.toThrow(/sensitive-lite\/src\/sensitive-string\.ts/);
    } finally {
      Object.defineProperty(globals, COPY_KEY, { value: first, configurable: true });
    }
  });

  it('keeps the brand off every enumeration of a value', () => {
    const value = new lite.Sensitive(CANARY, 'credential', 'k');

    expect(COPY_KEY in value).toBe(true);
    expect(Object.getOwnPropertySymbols(value)).not.toContain(COPY_KEY);
    expect(Object.keys(value)).toEqual(['klass', 'label']);
    expect(JSON.stringify({ value })).not.toContain(CANARY);
  });
});

describe('at use, a value of another evaluation is refused, naming it', () => {
  const audits: unknown[] = [];
  const ctx: RevealContext = { name: 'copy', auditReveal: (...args) => audits.push(args) };

  afterEach(() => {
    audits.length = 0;
  });

  /** A value from a second evaluation, and this file's functions to hand it to. */
  async function foreign(): Promise<lite.Sensitive<'credential'>> {
    const other = await reevaluate();
    return new other.Sensitive(CANARY, 'credential', 'foreign');
  }

  const mine = (): lite.Sensitive<'credential'> => new lite.Sensitive(CANARY, 'credential', 'mine');

  it.each<[string, (value: lite.Sensitive<'credential'>) => unknown]>([
    ['equals', (value) => mine().equals(value, ctx)],
    ['concat', (value) => concat(mine(), value, ctx)],
    ['template', (value) => templateFor(lite.Sensitive)({ ctx })`a${value}`],
    ['hmac', (value) => hmac(mine(), 'sha256', value, {}, ctx)],
    ['toWorkerPayload', (value) => toWorkerPayload({ value }, { context: ctx })],
    [
      'unwrapSensitiveByPath',
      (value) => unwrapSensitiveByPath({ a: value }, { a: 'credential' }, ctx),
    ],
    [
      'unwrapSensitiveByPath',
      (value) => unwrapSensitiveByPath({ a: [value] }, { a: 'credential' }, ctx),
    ],
    [
      'checkSensitiveFieldsWrapped',
      (value) => checkSensitiveFieldsWrapped({ a: value }, { a: 'credential' }),
    ],
    [
      'validateSensitiveFieldConfig',
      (value) => validateSensitiveFieldConfig({ a: [value] }, { a: 'credential' }),
    ],
    [
      'wrapSensitiveByPath',
      (value) => wrapFor(lite.Sensitive).wrapSensitiveByPath(value, { a: 'credential' }),
    ],
    ['isSealed', (value) => isSealed(value)],
    ['policyOf', (value) => lite.policyOf(value)],
    ['guardsOf', (value) => lite.guardsOf(value)],
    // The state readers read a value's guards as `guardsOf()` does, and refuse
    // under its name.
    ['guardsOf', (value) => isExpired(value)],
    ['guardsOf', (value) => isRevoked(value)],
    ['guardsOf', (value) => revealsRemaining(value)],
    ['substring', (value) => substring(value, 0, 3, ctx)],
    ['hmac', (value) => hmac(value, 'sha256', KEY, {}, ctx)],
  ])('%s', async (operation, use) => {
    const value = await foreign();
    let thrown: unknown;

    try {
      use(value);
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toMatchObject({ name: 'ForeignCopyError', code: 'foreign-copy' });
    expect((thrown as Error).message).toMatch(/another evaluation of .*sensitive-string\.ts/);
    expect((thrown as Error).message).not.toContain(CANARY);
    if (operation !== 'substring') {
      expect((thrown as { operation?: string }).operation).toBe(operation);
    }
    // Refused before either value was read.
    expect(audits).toEqual([]);
  });

  // Each of these reads the value's policy or binding before its plaintext,
  // through a reader that names no operation, so the refusal carries none.
  it.each<[string, (value: lite.Sensitive<'credential'>) => unknown]>([
    ['concat, the foreign value first', (value) => concat(value, mine(), ctx)],
    ['mask', (value) => mask(value, { showLast: 4 }, ctx)],
    ['hash', (value) => hash(value, 'sha256', {}, ctx)],
    ['startsWith', (value) => startsWith(value, 'L', undefined, ctx)],
    ['reclassify', (value) => reclassify(value, 'sensitive', undefined, ctx)],
  ])('%s', async (_operation, use) => {
    const value = await foreign();
    let thrown: unknown;

    try {
      use(value);
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toMatchObject({ name: 'ForeignCopyError', code: 'foreign-copy' });
    expect((thrown as Error).message).not.toContain(CANARY);
    expect(audits).toEqual([]);
  });

  it('names another installation when the brand says one', () => {
    const elsewhere = Object.create({
      [COPY_KEY]: { path: '/elsewhere/sensitive-string.js', version: '9.9.9', evaluation: 1 },
    }) as lite.Sensitive<'credential'>;

    expect(() => mine().equals(elsewhere, ctx)).toThrow(
      /^equals: the value was made by another copy of @platform-sec\/sensitive-string-lite, 9\.9\.9 at \/elsewhere\/sensitive-string\.js/
    );
  });

  it('says earlier only for a value of an earlier evaluation', () => {
    const ours = (mine() as unknown as { [COPY_KEY]: { path: string; evaluation: number } })[
      COPY_KEY
    ];
    const earlier = Object.create({
      [COPY_KEY]: { path: ours.path, version: LITE_VERSION, evaluation: ours.evaluation - 1 },
    }) as lite.Sensitive<'credential'>;

    expect(() => mine().equals(earlier, ctx)).toThrow(
      /^equals: the value was made by an earlier evaluation/
    );
  });

  it('names a copy of the same version at another path, and how to load one', () => {
    const chunk = Object.create({
      [COPY_KEY]: {
        path: '/app/.next/server/chunks/route.js',
        version: LITE_VERSION,
        evaluation: 2,
      },
    }) as lite.Sensitive<'credential'>;

    expect(() => mine().equals(chunk, ctx)).toThrow(
      /^equals: the value was made by another copy of @platform-sec\/sensitive-string-lite \S+, at \/app\/\.next\/server\/chunks\/route\.js \(evaluation 2\)/
    );
    expect(() => mine().equals(chunk, ctx)).toThrow(/serverExternalPackages/);
  });

  it('still refuses a plain object as before, with no brand to name', () => {
    expect(() => mine().equals({} as unknown as string, ctx)).toThrow(
      /^equals expects a string or a sensitive value; received an object$/
    );
    expect(() => substring({} as lite.Sensitive<'sensitive'>, 0, 1, ctx)).toThrow(TypeError);
  });

  it('does not take a proxy of its own value for another copy', () => {
    // A Proxy forwards the prototype, and with it this evaluation's brand, but
    // fails the private brand check. It is not from another copy, and is
    // refused as any other non-value is.
    const proxied = new Proxy(mine(), {});
    let thrown: unknown;

    try {
      substring(proxied, 0, 1, ctx);
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(TypeError);
    expect(thrown).not.toHaveProperty('code', 'foreign-copy');
    expect(audits).toEqual([]);
  });

  it('the walkers answer rather than throw: unreadable, and sensitive', async () => {
    const value = await foreign();
    const record = { user: 'ann', token: value };

    expect(redactInStructure(record)).toEqual({ user: 'ann', token: UNREADABLE });
    expect(redactCopy(record)).toEqual({ user: 'ann', token: UNREADABLE });
    expect(containsSensitive(record)).toBe(true);
    expect([...sensitiveClassesIn(record)]).toEqual(['credential']);
    expect(JSON.stringify(redactInStructure(record))).not.toContain(CANARY);
    expect(audits).toEqual([]);
  });
});
