/**
 * The operations as functions of a value (step 2c).
 *
 * The string, regex, hash and mask operations are functions in `strings.ts`,
 * `regex.ts`, `hashing.ts` and `masking.ts`, not members of `Sensitive`, so a
 * class from `createSensitive()` carries none of them. `SensitiveString` keeps
 * each as a member that calls its function with the context filled from the
 * ambient one. These tests pin that split: what the base no longer has, that
 * each function answers what its member answers and audits it the same way,
 * that a function never reads the ambient context, and that its frames stay
 * out of a stack development mode captures.
 */

import { afterEach, describe, expect, it } from 'vitest';
import {
  getPolicy,
  registerPolicy,
  resetPolicies,
  SensitiveString,
  withDevMode,
  withRevealContext,
  type RevealContext,
  type RevealDetails,
  type SensitivityClass,
  type SensitivityPolicy,
} from '../index.js';
import { createSensitive } from '@platform-sec/sensitive-string-lite';
import { devModeObserver } from '@platform-sec/sensitive-string-lite/dev-mode';
import * as hashing from '../../../sensitive-lite/src/hashing.js';
import * as masking from '../../../sensitive-lite/src/masking.js';
import * as regex from '../../../sensitive-lite/src/regex.js';
import { devInfo } from '../../../sensitive-lite/src/dev-mode.js';
import { deriveSensitiveString, Sensitive } from '../../../sensitive-lite/src/sensitive-string.js';
import * as strings from '../../../sensitive-lite/src/strings.js';

const CANARY = 'LEAKED_SECRET_ops_9d41c2';
const KEY = 'k'.repeat(32);

type Value = Sensitive<SensitivityClass>;
type Call = (value: Value, ctx: RevealContext | undefined) => unknown;

/**
 * Each operation as a function and as the facade's member, with the same
 * arguments. A member added to the facade without a row fails the first test.
 */
const OPERATIONS: Record<string, { readonly fn: Call; readonly member: Call }> = {
  mask: {
    fn: (v, c) => masking.mask(v, { showLast: 2 }, c),
    member: (v, c) => (v as SensitiveString).mask({ showLast: 2 }, c),
  },
  hash: {
    fn: (v, c) => hashing.hash(v, 'sha256', {}, c),
    member: (v, c) => (v as SensitiveString).hash('sha256', {}, c),
  },
  hmac: {
    fn: (v, c) => hashing.hmac(v, 'sha256', KEY, {}, c),
    member: (v, c) => (v as SensitiveString).hmac('sha256', KEY, {}, c),
  },
  concat: {
    fn: (v, c) => strings.concat(v, '-tail', c),
    member: (v, c) => (v as SensitiveString).concat('-tail', c),
  },
  map: {
    fn: (v, c) => strings.map(v, (s) => s.toLowerCase(), c),
    member: (v, c) => (v as SensitiveString).map((s) => s.toLowerCase(), c),
  },
  reclassify: {
    fn: (v, c) => strings.reclassify(v, 'credential', 'moved', c),
    member: (v, c) => (v as SensitiveString).reclassify('credential', 'moved', c),
  },
  substring: {
    fn: (v, c) => strings.substring(v, 2, 9, c),
    member: (v, c) => (v as SensitiveString).substring(2, 9, c),
  },
  slice: {
    fn: (v, c) => strings.slice(v, -6, undefined, c),
    member: (v, c) => (v as SensitiveString).slice(-6, undefined, c),
  },
  trim: { fn: (v, c) => strings.trim(v, c), member: (v, c) => (v as SensitiveString).trim(c) },
  trimStart: {
    fn: (v, c) => strings.trimStart(v, c),
    member: (v, c) => (v as SensitiveString).trimStart(c),
  },
  trimEnd: {
    fn: (v, c) => strings.trimEnd(v, c),
    member: (v, c) => (v as SensitiveString).trimEnd(c),
  },
  toLowerCase: {
    fn: (v, c) => strings.toLowerCase(v, c),
    member: (v, c) => (v as SensitiveString).toLowerCase(c),
  },
  toUpperCase: {
    fn: (v, c) => strings.toUpperCase(v, c),
    member: (v, c) => (v as SensitiveString).toUpperCase(c),
  },
  padStart: {
    fn: (v, c) => strings.padStart(v, 40, '*', c),
    member: (v, c) => (v as SensitiveString).padStart(40, '*', c),
  },
  padEnd: {
    fn: (v, c) => strings.padEnd(v, 40, undefined, c),
    member: (v, c) => (v as SensitiveString).padEnd(40, undefined, c),
  },
  charAt: {
    fn: (v, c) => strings.charAt(v, 3, c),
    member: (v, c) => (v as SensitiveString).charAt(3, c),
  },
  at: {
    fn: (v, c) => strings.at(v, -1, c),
    member: (v, c) => (v as SensitiveString).at(-1, c),
  },
  startsWith: {
    fn: (v, c) => strings.startsWith(v, 'LEAKED', undefined, c),
    member: (v, c) => (v as SensitiveString).startsWith('LEAKED', undefined, c),
  },
  endsWith: {
    fn: (v, c) => strings.endsWith(v, 'c2', undefined, c),
    member: (v, c) => (v as SensitiveString).endsWith('c2', undefined, c),
  },
  includes: {
    fn: (v, c) => strings.includes(v, 'SECRET', 3, c),
    member: (v, c) => (v as SensitiveString).includes('SECRET', 3, c),
  },
  indexOf: {
    fn: (v, c) => strings.indexOf(v, '_', 8, c),
    member: (v, c) => (v as SensitiveString).indexOf('_', 8, c),
  },
  lastIndexOf: {
    fn: (v, c) => strings.lastIndexOf(v, '_', undefined, c),
    member: (v, c) => (v as SensitiveString).lastIndexOf('_', undefined, c),
  },
  split: {
    fn: (v, c) => strings.split(v, /_/, 3, c),
    member: (v, c) => (v as SensitiveString).split(/_/, 3, c),
  },
  replace: {
    fn: (v, c) => strings.replace(v, /SECRET/, '$&!', c),
    member: (v, c) => (v as SensitiveString).replace(/SECRET/, '$&!', c),
  },
  replaceAll: {
    fn: (v, c) => strings.replaceAll(v, '_', '-', c),
    member: (v, c) => (v as SensitiveString).replaceAll('_', '-', c),
  },
  test: {
    fn: (v, c) => regex.test(v, /ops_\d/, c),
    member: (v, c) => (v as SensitiveString).test(/ops_\d/, c),
  },
  search: {
    fn: (v, c) => regex.search(v, /\d/, c),
    member: (v, c) => (v as SensitiveString).search(/\d/, c),
  },
  match: {
    fn: (v, c) => regex.match(v, /(SECRET)_(x)?(ops)/, c),
    member: (v, c) => (v as SensitiveString).match(/(SECRET)_(x)?(ops)/, c),
  },
  matchGroups: {
    fn: (v, c) => regex.matchGroups(v, /(?<word>SECRET)_(?<none>x)?(?<tail>ops)/, c),
    member: (v, c) =>
      (v as SensitiveString).matchGroups(/(?<word>SECRET)_(?<none>x)?(?<tail>ops)/, c),
  },
  matchAll: {
    fn: (v, c) => [...regex.matchAll(v, /_(\w)/g, c)],
    member: (v, c) => [...(v as SensitiveString).matchAll(/_(\w)/g, c)],
  },
};

/** The members a value of a class from `createSensitive()` has. */
const BASE_MEMBERS = [
  'clear',
  'clearedAt',
  'constructor',
  'equals',
  'isCleared',
  'isEmpty',
  'length',
  'reveal',
  'revealBytes',
  'revealCount',
  'serialize',
  'toBSON',
  'toJSON',
  'toString',
];

/** A protected value, of any bound class. */
function isValue(result: unknown): result is Value {
  return result instanceof Sensitive;
}

/**
 * A result with every protected value replaced by what it holds, its class and
 * its label, read with no context, so a function's answer and its member's can
 * be compared as data.
 */
function plain(result: unknown): unknown {
  if (isValue(result)) {
    return { klass: result.klass, label: result.label, value: result.reveal(undefined) };
  }

  if (Array.isArray(result)) {
    return result.map(plain);
  }

  if (result !== null && typeof result === 'object') {
    return Object.fromEntries(Object.entries(result).map(([key, part]) => [key, plain(part)]));
  }

  return result;
}

/** Every protected value in a result, at any depth. */
function protectedIn(result: unknown): Value[] {
  if (isValue(result)) return [result];
  if (Array.isArray(result)) return result.flatMap(protectedIn);
  if (result !== null && typeof result === 'object') {
    return Object.values(result).flatMap(protectedIn);
  }
  return [];
}

function recorder(): {
  operations: string[];
  contexts: (RevealContext | null)[];
  policy: SensitivityPolicy;
  ctx: RevealContext;
} {
  const operations: string[] = [];
  const contexts: (RevealContext | null)[] = [];
  const policy: SensitivityPolicy = {
    ...getPolicy('sensitive'),
    checkRevealAllowed(ctx) {
      contexts.push(ctx);
    },
  };
  const ctx: RevealContext = {
    name: 'ops',
    auditReveal(_value, details: RevealDetails) {
      operations.push(JSON.stringify(details));
    },
  };
  return { operations, contexts, policy, ctx };
}

afterEach(() => {
  resetPolicies();
});

describe('the operations are functions, not members of the base', () => {
  it('leaves the base with its own members only, and the facade with every operation', () => {
    const Bound = createSensitive();
    const moved = Object.keys(OPERATIONS);

    expect(Object.getOwnPropertyNames(Sensitive.prototype).sort()).toEqual(
      [...BASE_MEMBERS].sort()
    );

    for (const name of moved) {
      expect(name in Bound.prototype).toBe(false);
      expect(typeof Object.getOwnPropertyDescriptor(SensitiveString.prototype, name)?.value).toBe(
        'function'
      );
    }
  });

  it('has a row for every member the facade adds over the base that runs the gate', () => {
    const notOperations = new Set([
      'constructor',
      'reveal',
      'revealBytes',
      'serialize',
      'equals',
      'clear',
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
      '__devInfo',
      'isSealed',
    ]);
    const own = Object.getOwnPropertyNames(SensitiveString.prototype).filter(
      (name) => !notOperations.has(name)
    );

    expect(own.sort()).toEqual(Object.keys(OPERATIONS).sort());
  });
});

describe('each function answers and audits as its member does', () => {
  it.each(Object.keys(OPERATIONS))('%s', (name) => {
    const lite = recorder();
    const facade = recorder();
    const Bound = createSensitive({ policies: { sensitive: lite.policy } });
    registerPolicy(facade.policy, { overwrite: true });
    const value = new Bound(CANARY, 'sensitive', 'ops');
    const member = new SensitiveString(CANARY, 'sensitive', 'ops');

    const fromFunction = OPERATIONS[name]!.fn(value, lite.ctx);
    const fromMember = OPERATIONS[name]!.member(member, facade.ctx);

    expect(lite.operations).toEqual(facade.operations);
    expect(lite.operations).toHaveLength(1);
    expect(lite.contexts.length).toBeGreaterThan(0);
    expect(lite.contexts.every((ctx) => ctx === lite.ctx)).toBe(true);
    expect(plain(fromFunction)).toEqual(plain(fromMember));

    // A value a function returns is built under the value's own class and
    // keeps its constraints, the shared reveal count included.
    for (const part of protectedIn(fromFunction)) {
      expect(part).toBeInstanceOf(Bound);
      expect(String(part)).not.toContain(CANARY);
      expect(part.revealCount).toBe(value.revealCount);
    }

    for (const part of protectedIn(fromMember)) {
      expect(part).toBeInstanceOf(SensitiveString);
    }
  });

  it('refuses a partial query and a mask for a credential, as the members do', () => {
    const Bound = createSensitive();
    const value = new Bound(CANARY, 'credential', 'key');

    expect(() => strings.startsWith(value, 'L', undefined, undefined)).toThrow(
      "Partial queries are not allowed for sensitivity class 'credential'"
    );
    expect(() => regex.test(value, /L/, undefined)).toThrow(/Partial queries are not allowed/);
    expect(() => masking.mask(value, {}, undefined)).toThrow(
      "Masking is not allowed for sensitivity class 'credential' (key)"
    );
    expect(value.revealCount).toBe(0);
  });

  it('refuses something that is not a value with a TypeError, reading nothing', () => {
    const notAValue = { klass: 'sensitive', label: 'fake' } as unknown as Value;

    expect(() => strings.substring(notAValue, 0, 1, undefined)).toThrow(TypeError);
    expect(() => regex.match(notAValue, /x/, undefined)).toThrow(TypeError);
    expect(() => hashing.hash(notAValue, 'sha256', {}, undefined)).toThrow(TypeError);
  });
});

describe('a function reads only the context it is given', () => {
  it.each(Object.keys(OPERATIONS))(
    '%s ignores the ambient context, even on a facade value',
    (name) => {
      const { operations, contexts, policy, ctx } = recorder();
      registerPolicy(policy, { overwrite: true });
      const value = new SensitiveString(CANARY, 'sensitive', 'facade');

      withRevealContext(ctx, () => OPERATIONS[name]!.fn(value, undefined));

      expect(contexts.length).toBeGreaterThan(0);
      expect(contexts.every((seen) => seen === null)).toBe(true);
      expect(operations).toEqual([]);
    }
  );
});

describe('development mode names the caller, not an operation module', () => {
  it.each([
    [
      'a function on a class from createSensitive()',
      (v: Value) => strings.substring(v, 0, 3, undefined),
    ],
    ['a regex function', (v: Value) => regex.match(v, /S/, undefined)],
    ['a facade member', (v: Value) => (v as SensitiveString).hash('sha256')],
  ])('%s', (_name, operate) => {
    withDevMode({ enabled: true, captureStackTraces: true }, () => {
      const Bound = createSensitive({ observers: [devModeObserver] });
      const value =
        _name === 'a facade member'
          ? new SensitiveString('value', 'sensitive')
          : new Bound('value', 'sensitive');

      operate(value);

      const first = (devInfo(value)?.lastRevealStack ?? '').split('\n')[0] ?? '';

      expect(first).toContain('operations.test.ts');
      for (const file of [
        'strings.ts',
        'regex.ts',
        'hashing.ts',
        'operations.ts:',
        'facade.ts',
        'sensitive-string.ts',
        'observer.ts',
        'dev-mode.ts',
      ]) {
        expect(first).not.toContain(file);
      }
    });
  });
});

describe('hmac() checks its operands before it reads either', () => {
  function recording(): { log: string[]; ctx: RevealContext } {
    const log: string[] = [];
    return {
      log,
      ctx: { name: 'hmac', auditReveal: (value) => log.push(value.label ?? '?') },
    };
  }

  it('refuses a key of another binding with nothing read', () => {
    const { log, ctx } = recording();
    const value = new SensitiveString(CANARY, 'sensitive', 'value');
    const key = new (createSensitive())('k'.repeat(32), 'credential', 'key');

    expect(() => hashing.hmac(value, 'sha256', key, {}, ctx)).toThrow(/two different factories/);
    expect(() => value.hmac('sha256', key, {}, ctx)).toThrow(/two different factories/);
    expect(log).toEqual([]);
    expect([value.revealCount, key.revealCount]).toEqual([0, 0]);
  });

  it('refuses a value that is not one with nothing read', () => {
    const { log, ctx } = recording();
    const key = new SensitiveString('k'.repeat(32), 'credential', 'key');
    const fake = {
      policy: getPolicy('sensitive'),
      label: 'fake',
    } as unknown as Sensitive<'sensitive'>;

    expect(() => hashing.hmac(fake, 'sha256', key, {}, ctx)).toThrow(TypeError);
    expect(log).toEqual([]);
  });
});

describe("a value's policy is its binding's, whatever is written on it", () => {
  it('ignores an own `policy` property for rendering, the policy hook and the gate', () => {
    const value = new SensitiveString(CANARY, 'credential', 'shadowed');
    value.revoke('pinned');
    const loose = { name: 'credential', redact: (raw: string) => raw };
    Object.defineProperty(value, 'policy', { value: loose });

    expect(String(value)).not.toContain(CANARY);
    expect(JSON.stringify(value)).not.toContain(CANARY);
    expect(() => value.reveal()).toThrow(/revoked/i);
    expect(() => value.startsWith('LEAK')).toThrow();
  });

  it('refuses reclassify() to a class with no policy, before it reads', () => {
    const log: string[] = [];
    const ctx: RevealContext = { name: 'r', auditReveal: () => log.push('read') };
    const value = new SensitiveString(CANARY, 'sensitive', 'r');

    expect(() => value.reclassify('bogus' as SensitivityClass, undefined, ctx)).toThrow(
      "No policy registered for sensitivity class 'bogus'"
    );
    expect(() => strings.reclassify(value, 'bogus' as SensitivityClass, undefined, ctx)).toThrow(
      'No policy registered'
    );
    expect(log).toEqual([]);
    expect(value.revealCount).toBe(0);
  });

  it('refuses any derivation to a class with no policy, the backstop for a later operation', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'r');

    expect(() =>
      deriveSensitiveString('derived', 'bogus' as SensitivityClass, 'r', [value])
    ).toThrow("No policy registered for sensitivity class 'bogus'");
    expect(deriveSensitiveString('derived', 'sensitive', 'r', [value]).klass).toBe('sensitive');
  });
});
