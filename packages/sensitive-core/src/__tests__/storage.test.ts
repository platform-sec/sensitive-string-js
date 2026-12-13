/**
 * Sealing is a storage a class is bound with, not a branch the base takes on a
 * process switch. `SensitiveString` is bound with `sealedStorage`, a class from
 * `createSensitive()` only when given it as `storage`, and a class without it
 * stores every value as a string and refuses a request for a box rather than
 * quietly holding the string. The base's module graph loads no cipher, which
 * `observers.test.ts` pins with the rest of the features.
 */

import * as util from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ClearedSensitiveValueError,
  SealingUnavailableError,
  SensitiveString,
  setSealing,
  type SensitiveStringOptions,
  type SensitivityClass,
} from '../index.js';
import {
  createSensitive,
  type ClassOptions,
  type ValueStorage,
} from '@platform-sec/sensitive-string-lite';
import { devModeObserver } from '@platform-sec/sensitive-string-lite/dev-mode';
import { sealedStorage } from '@platform-sec/sensitive-string-lite/sealing';
import { isSealed } from '../../../sensitive-lite/src/sealed-storage.js';
import { setSealingLimits } from '../../../sensitive-lite/src/sealing.js';
import { Sensitive } from '../../../sensitive-lite/src/sensitive-string.js';
import { ValueStorage as StorageHandle } from '../../../sensitive-lite/src/storage.js';
import * as strings from '../../../sensitive-lite/src/strings.js';
import { resetSealing } from '../testing.js';

const CANARY = 'LEAKED_SECRET_storage_4b8e21';

type Value = Sensitive<SensitivityClass>;

interface Maker {
  readonly make: (value: string, options?: SensitiveStringOptions) => Value;
  readonly fromBuffer: (bytes: Buffer) => Value;
}

function makerFor(cls: typeof Sensitive): Maker {
  return {
    make: (value, options) =>
      new cls(value, 'credential', 'label', options as ClassOptions | undefined),
    fromBuffer: (bytes) => cls.fromBuffer(bytes, 'credential', 'label'),
  };
}

afterEach(() => {
  resetSealing();
});

/** The ways a class can be made, with whether it can seal. */
const CLASSES: [string, () => Maker, boolean][] = [
  ['SensitiveString', () => makerFor(SensitiveString), true],
  [
    'a class given sealedStorage',
    () => makerFor(createSensitive({ storage: sealedStorage })),
    true,
  ],
  ['a class given none', () => makerFor(createSensitive()), false],
  ['the base class', () => makerFor(Sensitive), false],
];

function expectProtected(value: Value): void {
  expect(String(value)).not.toContain(CANARY);
  expect(JSON.stringify(value)).not.toContain(CANARY);
  expect(util.inspect(value)).not.toContain(CANARY);
}

describe.each(CLASSES)('%s', (_name, makeClass, seals) => {
  it(seals ? 'seals a value asked to be sealed' : 'refuses { sealed: true }', () => {
    const { make } = makeClass();

    // A truthy non-boolean from untyped code is a request too, as the storage
    // reads it.
    const requests = [true, 1, 'yes', {}] as unknown as boolean[];

    if (!seals) {
      for (const sealed of requests) {
        expect(() => make(CANARY, { sealed })).toThrow(/cannot seal a value/);
      }
      return;
    }

    for (const sealed of requests) {
      expect(isSealed(make(CANARY, { sealed }))).toBe(true);
    }

    const value = make(CANARY, { sealed: true });

    expect(isSealed(value)).toBe(true);
    expect(value.reveal(undefined)).toBe(CANARY);
    expect(value.length).toBe(CANARY.length);
    expectProtected(value);
  });

  it(seals ? 'builds a sealed value from bytes' : 'refuses fromBuffer()', () => {
    const { fromBuffer } = makeClass();
    const bytes = Buffer.from(CANARY, 'utf8');

    if (!seals) {
      expect(() => fromBuffer(bytes)).toThrow(/cannot seal a value.*sealedStorage/);
      return;
    }

    const value = fromBuffer(bytes);

    expect(bytes.every((byte) => byte === 0)).toBe(true);
    expect(isSealed(value)).toBe(true);
    expect(value.revealBytes(undefined).toString('utf8')).toBe(CANARY);
    expect(value.length).toBe(CANARY.length);
    expectProtected(value);
  });

  it(seals ? 'follows sealByDefault' : 'ignores sealByDefault', () => {
    const { make } = makeClass();
    setSealing({ sealByDefault: true });

    const value = make(CANARY);

    expect(isSealed(value)).toBe(seals);
    expect(value.reveal(undefined)).toBe(CANARY);
  });

  it('stores a value as a string by default and under { sealed: false }', () => {
    const { make } = makeClass();

    for (const value of [make(CANARY), make(CANARY, { sealed: false })]) {
      expect(isSealed(value)).toBe(false);
      expect(value.reveal(undefined)).toBe(CANARY);
      expectProtected(value);
    }
  });
});

describe('a class given sealedStorage', () => {
  const Bound = createSensitive({ storage: sealedStorage });

  it('seals a derivative of a sealed value whatever the default', () => {
    const sealed = new Bound(CANARY, 'credential', 'label', { sealed: true });
    const plain = new Bound('-tail', 'credential', 'label');

    const part = strings.substring(sealed, 0, 6, undefined);
    const joined = strings.concat(plain, sealed, undefined);
    const fromPlain = strings.map(plain, (raw) => raw.toUpperCase(), undefined);

    expect(isSealed(part)).toBe(true);
    expect(isSealed(joined)).toBe(true);
    expect(isSealed(fromPlain)).toBe(false);
    expect(part.reveal(undefined)).toBe(CANARY.slice(0, 6));
    expect(joined.reveal(undefined)).toBe(`-tail${CANARY}`);
    expectProtected(joined);
  });

  it('compares a sealed value with a string and with either kind of value', () => {
    const sealed = new Bound(CANARY, 'credential', 'label', { sealed: true });

    expect(sealed.equals(CANARY, undefined)).toBe(true);
    expect(sealed.equals(`${CANARY}x`, undefined)).toBe(false);
    expect(sealed.equals(new Bound(CANARY, 'credential'), undefined)).toBe(true);
    expect(new Bound(CANARY, 'credential').equals(sealed, undefined)).toBe(true);
  });

  it("erases the box on clear() and keeps the value's rendering", () => {
    const sealed = new Bound(CANARY, 'credential', 'label', { sealed: true });
    const rendering = String(sealed);

    sealed.clear(undefined);

    expect(() => sealed.reveal(undefined)).toThrow(ClearedSensitiveValueError);
    expect(() => sealed.length).toThrow(ClearedSensitiveValueError);
    expect(String(sealed)).toBe(rendering);
    expect(isSealed(sealed)).toBe(false);
  });

  it('zeroes the ciphertext on clear()', () => {
    const sealed = new Bound(CANARY, 'credential', 'label', { sealed: true });
    // The box is private; what clear() zeroes is seen through Buffer#fill.
    const fill = vi.spyOn(Buffer.prototype, 'fill');
    const zeroed: Buffer[] = [];

    try {
      sealed.clear(undefined);
      for (const [index, call] of fill.mock.calls.entries()) {
        const target = fill.mock.contexts[index] as Buffer;
        if (call[0] === 0) zeroed.push(target);
      }
    } finally {
      fill.mockRestore();
    }

    // generation, iv and tag around the ciphertext: 32 bytes of overhead.
    const box = zeroed.find((buffer) => buffer.length === Buffer.byteLength(CANARY) + 32);
    expect(box).toBeDefined();
    expect(box!.every((byte) => byte === 0)).toBe(true);
  });

  it('refuses a seal the process cannot make unless strict is off, and never for a derivative', () => {
    const sealed = new Bound(CANARY, 'credential', 'label', { sealed: true });
    // One key, already spent on the value above.
    setSealingLimits({ budget: 1, generations: 1 });

    expect(() => new Bound(CANARY, 'credential', 'label', { sealed: true })).toThrow(
      SealingUnavailableError
    );

    setSealing({ strict: false });
    const fallen = new Bound(CANARY, 'credential', 'label', { sealed: true });

    expect(isSealed(fallen)).toBe(false);
    expect(fallen.reveal(undefined)).toBe(CANARY);
    expect(() => strings.substring(sealed, 0, 4, undefined)).toThrow(SealingUnavailableError);
  });
});

describe('isSealed', () => {
  it('answers the facade member', () => {
    const sealed = new SensitiveString(CANARY, 'credential', 'label', { sealed: true });
    const plain = new SensitiveString(CANARY, 'credential', 'label');

    expect([sealed.isSealed, plain.isSealed]).toEqual([isSealed(sealed), isSealed(plain)]);
    expect([sealed.isSealed, plain.isSealed]).toEqual([true, false]);
  });

  it('is not a member of the base', () => {
    expect('isSealed' in Sensitive.prototype).toBe(false);
    expect('isSealed' in SensitiveString.prototype).toBe(true);
  });

  it('refuses anything but a protected value', () => {
    expect(() => isSealed({} as Value)).toThrow(TypeError);
  });
});

describe('only the package makes a storage', () => {
  it('refuses a storage it did not make', () => {
    const fakes: unknown[] = [{}, devModeObserver, { mode: () => 0 }, sealedStorage.name];

    for (const fake of fakes) {
      expect(() => createSensitive({ storage: fake as ValueStorage })).toThrow(
        /storage must be one the package makes/
      );
    }
  });

  it('cannot be constructed outside the package', () => {
    expect(
      () =>
        new StorageHandle(Symbol('ValueStorage'), 'fake', {
          mode: () => 0,
          sealString: () => undefined,
          measure: () => 0,
          sealBytes: () => {
            throw new Error('unreachable');
          },
        })
    ).toThrow(/made by the package/);
  });

  it('carries its name and grants nothing else', () => {
    expect(sealedStorage.name).toBe('sealed');
    expect(Object.keys(sealedStorage)).toEqual([]);
  });
});
