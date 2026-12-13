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
import { createHash, createHmac } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

const captured = vi.hoisted(() => ({
  updates: [] as Buffer[],
  compared: [] as Buffer[],
  // Decrypted buffers something turned into a string.
  decoded: [] as Buffer[],
}));

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  const createDecipheriv = ((...args: Parameters<typeof actual.createDecipheriv>) => {
    const decipher = actual.createDecipheriv(...args);
    const update = decipher.update.bind(decipher) as (...a: unknown[]) => Buffer;

    (decipher as unknown as { update: (...a: unknown[]) => Buffer }).update = (...a) => {
      const out = update(...a);
      const toString = out.toString.bind(out) as (...b: unknown[]) => string;
      (out as unknown as { toString: (...b: unknown[]) => string }).toString = (...b) => {
        captured.decoded.push(out);
        return toString(...b);
      };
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

import { SealedValueIntegrityError, SensitiveString } from '../index.js';
import { resetSealing } from '../testing.js';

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
  captured.decoded.length = 0;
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

  it('what reveal() decoded its string from', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    captured.updates.length = 0;

    expect(value.reveal(ctx)).toBe(CANARY);
    expectZeroed(captured.updates);
  });

  it('what hash() and hmac() digested, a protected key included', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    const key = new SensitiveString(`${CANARY}_key_material`, 'credential', 'key', {
      sealed: true,
    });
    captured.updates.length = 0;

    value.hash('sha256', {}, ctx);
    value.hmac('sha256', key, {}, ctx);
    expect(captured.updates).toHaveLength(3);
    expectZeroed(captured.updates);
  });

  it('nothing hash() and hmac() read into a string, which reveal() does', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    const key = new SensitiveString(`${CANARY}_key_material`, 'credential', 'key', {
      sealed: true,
    });

    value.hash('sha256', {}, ctx);
    value.hmac('sha256', key, {}, ctx);
    expect(captured.decoded).toEqual([]);

    value.reveal(ctx);
    expect(captured.decoded).toHaveLength(1);
  });
});

describe('a digest read as bytes', () => {
  // Non-ASCII, astral and a lone surrogate: the bytes a string read would have
  // encoded, so the digest is the one it always was.
  const TEXT = `${CANARY} caf\u00e9 \u20ac \u{1f511} \ud800`;
  const KEY = 'k\u00e9y-material-of-32-bytes-long!';

  it.each([false, true])('is the digest of the UTF-8 text, sealed: %s', (sealed) => {
    const value = new SensitiveString(TEXT, 'credential', 'api_key', { sealed });
    const key = new SensitiveString(KEY, 'credential', 'key', { sealed });

    expect(value.hash('sha256', {}, ctx).reveal(ctx)).toBe(
      createHash('sha256').update(TEXT, 'utf8').digest('hex')
    );
    expect(value.hmac('sha256', key, {}, ctx).reveal(ctx)).toBe(
      createHmac('sha256', KEY).update(TEXT, 'utf8').digest('hex')
    );
  });

  it('leaves a key the caller passed as bytes as it was', () => {
    const value = new SensitiveString(CANARY, 'credential', 'api_key', { sealed: true });
    const key = Buffer.from(KEY, 'utf8');

    value.hmac('sha256', key, {}, ctx);
    expect(key.toString('utf8')).toBe(KEY);
  });
});
