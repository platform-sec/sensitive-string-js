/**
 * A polluted `Object.prototype` must not choose a hash's parameters.
 *
 * Every parameter has a default, so a caller usually names the algorithm and
 * nothing else. Read from the caller's object, each parameter left out came
 * from `Object.prototype` instead, and a merge of untrusted JSON that wrote
 * `{"__proto__": {"rounds": 10}}` anywhere in the process hashed every new
 * password below the default and told `needsRehash` that a store hashed that
 * way was current. The floors bound how far a parameter can fall, not whether.
 *
 * The parameters are read synchronously when the call starts, before the first
 * `await`, so each test pollutes around the call alone and awaits the result
 * after the field is gone again.
 */
import { describe, expect, it } from 'vitest';

import { hashForStorage, needsRehash } from '../index.js';
import { readStoredParameters, type StoredParameters } from '../parameters.js';
import { hasArgon2, hasBcrypt } from './optional-modules.js';
import type { StorageHashOptions } from '../types.js';

const CANARY = 'LEAKED_SECRET_kdf_pollution_4r5t6y';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
function polluted<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

async function parametersOf(pending: ReturnType<typeof hashForStorage>): Promise<StoredParameters> {
  const stored = (await pending).reveal();

  expect(stored).not.toContain(CANARY);
  return readStoredParameters(stored);
}

type Case = [
  field: string,
  algorithm: StorageHashOptions['algorithm'],
  hostile: number,
  read: keyof StoredParameters,
  clean: number,
  available: boolean,
];

const CASES: Case[] = [
  ['rounds', 'bcrypt', 10, 'rounds', 12, hasBcrypt],
  ['timeCost', 'argon2id', 2, 'timeCost', 3, hasArgon2],
  ['memoryCost', 'argon2id', 19_456, 'memoryCost', 65_536, hasArgon2],
  ['hashLength', 'argon2id', 16, 'hashLength', 32, hasArgon2],
  ['parallelism', 'argon2id', 1, 'parallelism', 4, hasArgon2],
  ['keyLength', 'scrypt', 32, 'hashLength', 64, true],
  ['N', 'scrypt', 32_768, 'N', 16_384, true],
  ['r', 'scrypt', 16, 'r', 8, true],
  ['p', 'scrypt', 2, 'p', 1, true],
];

describe('hashForStorage', () => {
  for (const [field, algorithm, hostile, read, clean, available] of CASES) {
    it.skipIf(!available)(`does not read an inherited ${field} for ${algorithm}`, async () => {
      const own = await parametersOf(hashForStorage(CANARY, { algorithm, [field]: hostile }));
      expect(own[read]).toBe(hostile);

      const pending = polluted(field, hostile, () => hashForStorage(CANARY, { algorithm }));
      expect((await parametersOf(pending))[read]).toBe(clean);
    });
  }

  it('does not read an inherited algorithm when the caller names none', async () => {
    await expect(
      hashForStorage(CANARY, { algorithm: 'scrypt' }).then((stored) => stored.reveal())
    ).resolves.toMatch(/^\$scrypt\$/);

    const pending = polluted('algorithm', 'scrypt', () =>
      hashForStorage(CANARY, {} as StorageHashOptions)
    );
    await expect(pending).rejects.toThrow(/unknown algorithm undefined/);
  });
});

describe('needsRehash', () => {
  const weaker: [
    field: string,
    options: StorageHashOptions,
    hostile: number,
    available: boolean,
  ][] = [
    ['rounds', { algorithm: 'bcrypt', rounds: 10 }, 10, hasBcrypt],
    ['keyLength', { algorithm: 'scrypt', keyLength: 32 }, 32, true],
  ];

  for (const [field, options, hostile, available] of weaker) {
    it.skipIf(!available)(
      `reports a hash below the default under an inherited ${field}`,
      async () => {
        const stored = await hashForStorage(CANARY, options);

        expect(
          needsRehash(stored, {
            algorithm: options.algorithm,
            [field]: hostile,
          })
        ).toBe(false);
        expect(needsRehash(stored, { algorithm: options.algorithm })).toBe(true);

        polluted(field, hostile, () => {
          expect(needsRehash(stored, { algorithm: options.algorithm })).toBe(true);
        });
      }
    );
  }

  it('reads every parameter of a polluted prototype as absent at once', async () => {
    const stored = await hashForStorage(CANARY, { algorithm: 'scrypt' });
    const hostile: Record<string, unknown> = {
      N: 0,
      r: 0,
      p: 0,
      keyLength: 0,
      algorithm: 'bcrypt',
    };

    for (const [field, value] of Object.entries(hostile)) {
      expect(Object.hasOwn(Object.prototype, field)).toBe(false);
      prototype[field] = value;
    }

    try {
      expect(needsRehash(stored, { algorithm: 'scrypt' })).toBe(false);
    } finally {
      for (const field of Object.keys(hostile)) {
        delete prototype[field];
      }
    }
  });
});
