/**
 * Every buffer a sealed value decrypts into, or seals from, is zeroed before
 * the call returns.
 *
 * A sealed value's claim is that its byte paths leave no plaintext in process
 * memory, and the retention probe that measures it (`sealing-retention.timing`)
 * is excluded from `pnpm test`. Deleting any one `fill(0)` below passed every
 * gating test until this file: the bytes are outside the V8 heap and no
 * functional assertion reads a buffer after its owner dropped it. So the test
 * holds on to each buffer as it is made, through the module that makes it, and
 * reads it after the call.
 */
import { Buffer } from 'node:buffer';
import { afterEach, describe, expect, it, vi } from 'vitest';

const captured = vi.hoisted(() => ({ updates: [] as Buffer[], compared: [] as Buffer[] }));

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  const createDecipheriv = ((...args: Parameters<typeof actual.createDecipheriv>) => {
    const decipher = actual.createDecipheriv(...args);
    const update = decipher.update.bind(decipher) as (...a: unknown[]) => Buffer;

    (decipher as unknown as { update: (...a: unknown[]) => Buffer }).update = (...a) => {
      const out = update(...a);
      captured.updates.push(out);
      return out;
    };

    return decipher;
  }) as typeof actual.createDecipheriv;

  return { ...actual, default: { ...actual, createDecipheriv }, createDecipheriv };
});

vi.mock('../../../sensitive-lite/src/compare.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../sensitive-lite/src/compare.js')>();

  return {
    ...actual,
    constantTimeEqualsBytes: (a: Buffer, b: Buffer) => {
      captured.compared.push(a, b);
      return actual.constantTimeEqualsBytes(a, b);
    },
  };
});

import { resetSealing, SealedValueIntegrityError, SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_zeroing_7h2k9d';
const ctx = { name: 'zeroing-test' };

function expectZeroed(buffers: readonly Buffer[]): void {
  expect(buffers.length).toBeGreaterThan(0);

  for (const buffer of buffers) {
    expect(buffer.every((byte) => byte === 0)).toBe(true);
    expect(buffer.toString('latin1')).not.toContain(CANARY);
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  captured.updates.length = 0;
  captured.compared.length = 0;
  resetSealing();
});

describe('a sealed value zeroes', () => {
  it('the UTF-8 bytes a string was sealed from', () => {
    const made: Buffer[] = [];
    const from = Buffer.from.bind(Buffer) as (...args: unknown[]) => Buffer;

    vi.spyOn(Buffer, 'from').mockImplementation(((...args: unknown[]) => {
      const out = from(...args);

      if (args[0] === CANARY) {
        made.push(out);
      }

      return out;
    }) as typeof Buffer.from);

    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });

    expect(value.isSealed).toBe(true);
    expectZeroed(made);
  });

  it('both buffers equals() compared', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });

    expect(value.equals(CANARY, ctx)).toBe(true);
    expect(captured.compared).toHaveLength(2);
    expectZeroed(captured.compared);
  });

  it('what it decrypted before the tag check failed', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    // The label is in the additional data, so a rewrite leaves the ciphertext
    // decryptable and the tag wrong: `update()` has produced the plaintext by
    // the time `final()` refuses it.
    (value as unknown as { label: string }).label = 'harmless';
    captured.updates.length = 0;

    expect(() => value.reveal(ctx)).toThrow(SealedValueIntegrityError);
    expectZeroed(captured.updates);
  });
});
