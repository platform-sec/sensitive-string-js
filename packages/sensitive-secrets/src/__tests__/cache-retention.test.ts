import { Session } from 'node:inspector/promises';
import { describe, it, expect } from 'vitest';

import { BaseSecretSource } from '../source.js';
import type { ProviderResult, SecretRef } from '../types.js';

/**
 * What a source's cache keeps after a load, read through the inspector.
 *
 * The cache is a private field of a private field, so nothing in the public
 * API can look at it; the inspector can, and sees private fields, Map entries
 * and non-enumerable properties alike. Wrapped values are not descended into:
 * holding the plaintext is what a `SensitiveString` is for.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';
/** Only ever inside an array, which `materialize` leaves unwrapped. */
const ARRAY_CANARY = 'LEAKED_SECRET_c5_array';
/** A number classified as a credential, also left unwrapped. */
const NUMBER_CANARY = 987_654_321;
/** A field declared plain, which a cached load must keep: the walk's positive control. */
const PLAIN_MARK = 'db.internal.example';

/**
 * A provider with no state of its own, so the walk below finds the payload
 * only where the shared layer put it. The payload is built per call, and the
 * walk never enters a function, so the constants above are not reached.
 */
class StatelessSource extends BaseSecretSource {
  protected readonly sourceName = 'stateless';

  protected fetchSecret(ref: SecretRef): Promise<ProviderResult | null> {
    return Promise.resolve({
      payload: {
        kind: 'string',
        value: JSON.stringify({
          password: CANARY,
          host: PLAIN_MARK,
          backup_codes: [ARRAY_CANARY],
          pin: NUMBER_CANARY,
        }),
      },
      ref: { path: ref.path, version: '1', metadata: {} },
    });
  }
}

interface RemoteValue {
  readonly type: string;
  readonly className?: string;
  readonly objectId?: string;
  readonly value?: unknown;
}

interface PropertyList {
  readonly result?: readonly { readonly value?: RemoteValue }[];
  readonly privateProperties?: readonly { readonly value?: RemoteValue }[];
  readonly internalProperties?: readonly { readonly value?: RemoteValue }[];
}

/** Every string and number reachable from `root` through data, not code. */
async function reachable(root: object): Promise<string[]> {
  const session = new Session();
  session.connect();
  const key = '__cacheRetentionRoot';
  (globalThis as Record<string, unknown>)[key] = root;

  try {
    const { result } = (await session.post('Runtime.evaluate', {
      expression: `globalThis.${key}`,
    })) as { result: RemoteValue };
    const found: string[] = [];
    const seen = new Set<string>();
    const queue: RemoteValue[] = [result];

    while (queue.length > 0 && seen.size < 5_000) {
      const next = queue.shift();

      if (next === undefined) {
        break;
      }

      if (next.type === 'string' || next.type === 'number') {
        found.push(String(next.value));
        continue;
      }

      if (
        next.type !== 'object' ||
        next.objectId === undefined ||
        seen.has(next.objectId) ||
        next.className === 'SensitiveString'
      ) {
        continue;
      }

      seen.add(next.objectId);

      const properties = (await session.post('Runtime.getProperties', {
        objectId: next.objectId,
        ownProperties: true,
      })) as PropertyList;

      for (const list of [
        properties.result,
        properties.privateProperties,
        properties.internalProperties,
      ]) {
        for (const entry of list ?? []) {
          if (entry.value !== undefined) {
            queue.push(entry.value);
          }
        }
      }
    }

    return found;
  } finally {
    delete (globalThis as Record<string, unknown>)[key];
    session.disconnect();
  }
}

describe("a bulk load's cache entry", () => {
  it('keeps no unwrapped leaf a credential rule matched, after getAll', async () => {
    const source = new StatelessSource({ cache: { ttl: 60_000 } });
    const record = await source.getAll('prod/db', {
      fields: { host: 'plain' },
      fallback: 'credential',
    });

    // What the caller got: the array and the number are in neither map.
    expect([...record.plain.values()]).toEqual([PLAIN_MARK]);
    expect(record.keys).toContain('backup_codes');

    const kept = await reachable(source);

    expect(kept).toContain(PLAIN_MARK);
    expect(kept.filter((text) => text.includes(ARRAY_CANARY))).toEqual([]);
    expect(kept).not.toContain(String(NUMBER_CANARY));
    expect(kept.filter((text) => text.includes(CANARY))).toEqual([]);
  });

  it('keeps a declared plain field, which a cached getJson must still return', async () => {
    const source = new StatelessSource({ cache: { ttl: 60_000 } });
    const options = {
      fields: { host: 'plain', pin: 'plain' },
      fallback: 'credential',
    } as const;

    await source.getJson('prod/db', options);
    const kept = await reachable(source);
    const cached = await source.getJson('prod/db', options);

    expect(cached.fields.pin).toBe(NUMBER_CANARY);
    expect(kept).toContain(String(NUMBER_CANARY));
    expect(kept.filter((text) => text.includes(ARRAY_CANARY))).toEqual([]);
  });
});
