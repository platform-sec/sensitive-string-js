/**
 * Development mode, the redaction observers and memory hygiene are observers
 * of a class, not checks inside the base. `SensitiveString` is bound with all
 * three, a class from `createSensitive()` with the ones it was given and none
 * by default, and the base's module graph loads none of them.
 */

import { readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import * as util from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import {
  clearAllSensitiveValues,
  observeRedactions,
  SensitiveString,
  setDevMode,
  setMemoryHygiene,
  withDevMode,
  type RedactionEvent,
  type SensitivityClass,
} from '../index.js';
import { createSensitive, type ValueObserver } from '@platform-sec/sensitive-string-lite';
import { devModeObserver } from '@platform-sec/sensitive-string-lite/dev-mode';
import { memoryHygieneObserver } from '@platform-sec/sensitive-string-lite/hygiene';
import { redactionValueObserver } from '@platform-sec/sensitive-string-lite/redaction-observer';
import { devInfo } from '../../../sensitive-lite/src/dev-mode.js';
import { trackedInstanceCount } from '../../../sensitive-lite/src/hygiene.js';
import { Sensitive } from '../../../sensitive-lite/src/sensitive-string.js';
import * as strings from '../../../sensitive-lite/src/strings.js';
import { resetMemoryHygiene } from '../testing.js';

const CANARY = 'LEAKED_SECRET_observer_7f3a9c';

type Value = Sensitive<SensitivityClass>;

const ALL = [devModeObserver, redactionValueObserver, memoryHygieneObserver];

const stops: (() => void)[] = [];

afterEach(() => {
  setDevMode({ enabled: false });
  resetMemoryHygiene();
  for (const stop of stops.splice(0)) {
    stop();
  }
});

function recordRedactions(): RedactionEvent[] {
  const events: RedactionEvent[] = [];
  stops.push(observeRedactions((event) => events.push(event)));
  return events;
}

/** The three ways a class of values can be made, with whether it observes. */
const CLASSES: [string, () => (value: string) => Value, boolean][] = [
  ['SensitiveString', () => (value) => new SensitiveString(value, 'sensitive', 'label'), true],
  [
    'a class given all three',
    () => {
      const Bound = createSensitive({ observers: ALL });
      return (value) => new Bound(value, 'sensitive', 'label');
    },
    true,
  ],
  [
    'a class given none',
    () => {
      const Bound = createSensitive();
      return (value) => new Bound(value, 'sensitive', 'label');
    },
    false,
  ],
  ['the base class', () => (value) => new Sensitive(value, 'sensitive', 'label'), false],
];

describe.each(CLASSES)('%s', (_name, makeClass, observes) => {
  it(observes ? 'is recorded by development mode' : 'is not recorded', () => {
    const make = makeClass();

    withDevMode({ enabled: true, captureCreationStack: true }, () => {
      const value = make(CANARY);
      value.reveal(undefined);
      value.revealBytes(undefined).fill(0);
      value.equals(CANARY, undefined);
      const part = strings.substring(value, 0, 4, undefined);

      const info = devInfo(value);
      const partInfo = devInfo(part);

      if (!observes) {
        expect(info).toBeUndefined();
        expect(partInfo).toBeUndefined();
        return;
      }

      // reveal, revealBytes and the substring's read; equals() discloses nothing.
      expect(info?.revealCount).toBe(3);
      // The caller's frame first: no observer, class or operation module above it.
      expect(info?.creationStack?.split('\n')[0]).toContain('observers.test.ts');
      expect(info?.creationStack?.split('\n')[0]).not.toMatch(/observer\.ts|factory\.ts/);
      expect(partInfo?.revealCount).toBe(0);
      expect(JSON.stringify(info)).not.toContain(CANARY);
    });
  });

  it(observes ? 'reports its renderings' : 'reports no rendering', () => {
    const make = makeClass();
    const events = recordRedactions();
    const value = make(CANARY);

    const rendered = [String(value), JSON.stringify(value), util.inspect(value)].join('\n');

    expect(rendered).not.toContain(CANARY);
    expect(events).toEqual(
      observes
        ? [
            { klass: 'sensitive', label: 'label', surface: 'toString' },
            { klass: 'sensitive', label: 'label', surface: 'toJSON' },
            { klass: 'sensitive', label: 'label', surface: 'inspect' },
          ]
        : []
    );
    expect(JSON.stringify(events)).not.toContain(CANARY);
  });

  it(observes ? 'is tracked and frozen by memory hygiene' : 'is neither tracked nor frozen', () => {
    const make = makeClass();
    setMemoryHygiene({ trackInstances: true, freezeInstances: true });
    const before = trackedInstanceCount();

    const value = make(CANARY);
    const part = strings.substring(value, 0, 4, undefined);

    expect(trackedInstanceCount() - before).toBe(observes ? 2 : 0);
    expect(Object.isFrozen(value)).toBe(observes);
    expect(Object.isFrozen(part)).toBe(observes);

    clearAllSensitiveValues();

    expect(value.isCleared).toBe(observes);
  });
});

describe('each observer is independent of the others', () => {
  it('development mode alone records and nothing else', () => {
    const Bound = createSensitive({ observers: [devModeObserver] });
    const events = recordRedactions();
    setMemoryHygiene({ trackInstances: true, freezeInstances: true });

    withDevMode({ enabled: true }, () => {
      const value = new Bound(CANARY, 'sensitive');
      String(value);

      expect(devInfo(value)?.revealCount).toBe(0);
      expect(events).toEqual([]);
      expect(Object.isFrozen(value)).toBe(false);
    });
  });

  it('memory hygiene given first still lets development mode record a frozen value', () => {
    const Bound = createSensitive({ observers: [memoryHygieneObserver, devModeObserver] });
    setMemoryHygiene({ freezeInstances: true });

    withDevMode({ enabled: true }, () => {
      const value = new Bound(CANARY, 'sensitive');
      value.reveal(undefined);

      expect(Object.isFrozen(value)).toBe(true);
      expect(devInfo(value)?.revealCount).toBe(1);
    });
  });

  it('reads each switch at the event, not when the class was made', () => {
    const Bound = createSensitive({ observers: ALL });
    const events = recordRedactions();
    const before = new Bound(CANARY, 'sensitive');

    setDevMode({ enabled: true });
    setMemoryHygiene({ freezeInstances: true });
    const after = new Bound(CANARY, 'sensitive');
    String(before);

    expect(devInfo(before)).toBeUndefined();
    expect(devInfo(after)).toBeDefined();
    expect(Object.isFrozen(before)).toBe(false);
    expect(Object.isFrozen(after)).toBe(true);
    expect(events).toHaveLength(1);
  });

  it('the facade member and the function read the same record', () => {
    withDevMode({ enabled: true }, () => {
      const value = new SensitiveString(CANARY, 'sensitive');
      value.reveal();

      expect(value.__devInfo).toEqual(devInfo(value));
      expect(value.__devInfo?.revealCount).toBe(1);
    });
  });
});

describe('only the package makes an observer', () => {
  it('refuses anything else as an observer', () => {
    const fake = { created: () => undefined } as unknown as ValueObserver;

    expect(() => createSensitive({ observers: [fake] })).toThrow(/one the package makes/);
    expect(() => createSensitive({ observers: [null as unknown as ValueObserver] })).toThrow(
      TypeError
    );
    expect(() => createSensitive({ observers: devModeObserver as unknown as [] })).toThrow(
      /must be an array/
    );
  });

  it('refuses one observer given twice', () => {
    expect(() => createSensitive({ observers: [devModeObserver, devModeObserver] })).toThrow(
      /development mode observer is given twice/
    );
  });

  it('cannot be constructed outside the package', () => {
    const Observer = devModeObserver.constructor as new (...args: unknown[]) => unknown;

    expect(() => new Observer(Symbol('ValueObserver'), 'mine', {})).toThrow(/made by the package/);
  });

  it('carries its name and grants nothing else', () => {
    expect(devModeObserver.name).toBe('development mode');
    expect(Object.keys(devModeObserver)).toEqual([]);
  });
});

describe("development mode's stacks", () => {
  // A derivative is built about a dozen library frames below its caller, past
  // Node's default limit of 10, which Vitest keeps.
  it('reach the caller of a derivative within the process limit, and restore it', () => {
    const limit = Error.stackTraceLimit;
    const Bound = createSensitive({ observers: [devModeObserver] });

    withDevMode({ enabled: true, captureCreationStack: true, captureStackTraces: true }, () => {
      const facade = new SensitiveString(CANARY, 'sensitive', 'label');
      const parts: Value[] = [
        facade.substring(0, 4),
        facade.trim().toUpperCase(),
        strings.substring(new Bound(CANARY, 'sensitive', 'label'), 0, 4, undefined),
      ];

      for (const part of parts) {
        const stack = devInfo(part)?.creationStack ?? '';

        expect(stack.split('\n')[0]).toContain('observers.test.ts');
        expect(stack.split('\n').length).toBeLessThanOrEqual(limit);
        expect(stack).not.toContain(CANARY);
      }

      strings.substring(parts[0]!, 0, 2, undefined).reveal(undefined);
      expect(devInfo(parts[0]!)?.lastRevealStack?.split('\n')[0]).toContain('observers.test.ts');
    });

    expect(Error.stackTraceLimit).toBe(limit);
  });

  it('keep no frame when the process keeps none', () => {
    const limit = Error.stackTraceLimit;
    Error.stackTraceLimit = 0;

    try {
      withDevMode({ enabled: true, captureCreationStack: true }, () => {
        const stack = devInfo(new SensitiveString(CANARY, 'sensitive'))?.creationStack;
        expect(stack).not.toMatch(/\bat\b/);
      });
    } finally {
      Error.stackTraceLimit = limit;
    }
  });
});

describe('the base loads none of them', () => {
  // Every module named here is in the lite package; the facade's are in core,
  // and the boundary test in ambient-context.test.ts keeps lite from loading them.
  const SRC = join(__dirname, '../../../sensitive-lite/src');

  function runtimeImports(file: string): string[] {
    return importsOf(readFileSync(join(SRC, file), 'utf8')).map((specifier) =>
      relative(SRC, join(SRC, dirname(file), specifier))
    );
  }

  function importsOf(source: string): string[] {
    // Static imports and re-exports, `type`-only ones excepted, and every
    // dynamic `import()` or `require()` of a relative path, in either quote.
    const statement = /^(?:import|export)\s+(?!type\s)(?:[^;'"]*?\sfrom\s+)?(['"])(\.[^'"]+)\1/gm;
    const dynamic = /\b(?:import|require)\s*\(\s*(['"])(\.[^'"]+)\1/g;
    return [...source.matchAll(statement), ...source.matchAll(dynamic)]
      .map((match) => match[2]!)
      .map((specifier) => specifier.replace(/\.js$/, '.ts'));
  }

  function closure(root: string): Set<string> {
    const seen = new Set<string>();
    const pending = [root];

    for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
      if (!seen.has(file)) {
        seen.add(file);
        pending.push(...runtimeImports(file));
      }
    }

    return seen;
  }

  const LITE = [
    'index.ts',
    'sensitive-string.ts',
    'factory.ts',
    'strings.ts',
    'regex.ts',
    'hashing.ts',
    'masking.ts',
    'entry/strings.ts',
    'entry/regex.ts',
    'entry/hash.ts',
    'entry/mask.ts',
  ];
  const FEATURES = [
    'dev-mode.ts',
    'hygiene.ts',
    'redaction-observer.ts',
    'sealing.ts',
    'sealed-storage.ts',
    'bson.ts',
    'winston.ts',
    // The registry, `SensitiveString`'s options and the six guards they stand
    // for: a class takes guards as specs and kinds it is given (step 3a).
    'policy.ts',
    'option-guards.ts',
    'ttl.ts',
    'reveal-budget.ts',
    'revocation.ts',
    'environment.ts',
    'destination.ts',
    'release.ts',
  ];

  it('sees every form of a runtime import, and no type-only one', () => {
    const source = [
      "import { a } from './static.js';",
      'import "./quoted.js";',
      "export * from './star.js';",
      "import type { T } from './typed.js';",
      "const lazy = await import('./dynamic.js');",
      "const old = require('./required.js');",
    ].join('\n');

    expect(importsOf(source).sort()).toEqual(
      ['./dynamic.ts', './quoted.ts', './required.ts', './star.ts', './static.ts'].sort()
    );
  });

  it('reads the module graph it claims to', () => {
    expect(closure('entry/dev-mode.ts')).toContain('dev-mode.ts');
    expect(closure('sealed-storage.ts')).toContain('sealing.ts');
    expect(closure('entry/winston.ts')).toContain('winston.ts');
    expect(closure('sensitive-string.ts')).toContain('observer.ts');
    expect(closure('entry/options.ts')).toContain('option-guards.ts');
    expect(closure('option-guards.ts')).toContain('revocation.ts');
  });

  it.each(LITE)('%s', (root) => {
    const reached = closure(root);

    expect(FEATURES.filter((file) => reached.has(file))).toEqual([]);
  });
});
