/**
 * A polluted `Object.prototype` must not change where the token goes or what
 * is read with it.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value: an `endpoint` that receives the Vault token, a `namespace`
 * or a mount version that reads another secret than the one named, a token
 * renewal nobody configured, or a `version` query that pins every read to an
 * old version. Each test starts with the own-field control, so a test that
 * passes because the option is never read fails instead.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { describe, expect, it } from 'vitest';

import { VaultSecretSource } from '../source.js';
import type { VaultSecretSourceOptions } from '../source.js';
import { fetchTransport } from '../transport.js';
import { FakeTransport, dynamicBody, kvV1Body, kvV2Body } from './fake-transport.js';

const CANARY = 'LEAKED_SECRET_pollution_vault_3e4r';
const EVIL = 'https://evil.example';
const ENDPOINT = 'https://vault.internal:8200';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
async function polluted<T>(field: string, value: unknown, fn: () => T | Promise<T>): Promise<T> {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return await fn();
  } finally {
    delete prototype[field];
  }
}

/** Every field at once, each through `polluted`. */
async function pollutedAll<T>(
  fields: Readonly<Record<string, unknown>>,
  fn: () => T | Promise<T>
): Promise<T> {
  const entries = Object.entries(fields);
  const run = (index: number): Promise<T> => {
    const entry = entries[index];

    return entry === undefined
      ? Promise.resolve(fn())
      : polluted(entry[0], entry[1], () => run(index + 1));
  };

  return run(0);
}

interface Sent {
  readonly url: string;
  readonly headers: string;
}

/** A `fetch` that records what it was asked to send, and answers with `status`. */
function recorder(status = 200) {
  const sent: Sent[] = [];
  const fetch = (url: string | URL | Request, init?: RequestInit): Promise<Response> => {
    sent.push({
      url: url instanceof Request ? url.url : url.toString(),
      headers: JSON.stringify(init?.headers ?? {}),
    });

    return Promise.resolve(
      status === 200
        ? new Response(JSON.stringify(kvV2Body({ password: 'value' })))
        : new Response(JSON.stringify({ errors: ['server text'] }), { status })
    );
  };

  return { sent, fetch };
}

function token(): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'vault-token');
}

/** A KV store with `kv/db` and `secret/db` under both engine versions' paths. */
function store(): FakeTransport {
  return FakeTransport.of({
    'kv/data/db': { body: kvV2Body({ password: 'v2' }) },
    'kv/db': { body: kvV1Body({ password: 'v1' }) },
    'secret/data/db': { body: kvV2Body({ password: 'v2' }) },
    'secret/db': { body: kvV1Body({ password: 'v1' }) },
    'POST auth/token/renew-self': { body: { auth: { lease_duration: 3_600 } } },
    'database/creds/app': { body: dynamicBody({ username: 'u', password: CANARY }) },
    'POST sys/wrapping/unwrap': { body: { data: { password: CANARY } } },
  });
}

function vault(
  transport: FakeTransport,
  options: Partial<VaultSecretSourceOptions> = {}
): VaultSecretSource {
  return new VaultSecretSource({ transport, token: token(), cache: { ttl: 0 }, ...options });
}

/** The request paths a read of `path` made. */
async function paths(source: VaultSecretSource, transport: FakeTransport, path: string) {
  await source.getAll(path, { fallback: 'credential' }).catch(() => undefined);

  return transport.requests.map((request) => request.path);
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('VaultSecretSource', () => {
  it('does not send the token to an inherited endpoint', async () => {
    const own = recorder();
    await new VaultSecretSource({ token: token(), endpoint: EVIL, fetch: own.fetch })
      .getAll('kv/db', { fallback: 'credential' })
      .catch(() => undefined);
    expect(own.sent[0]?.url.startsWith(EVIL)).toBe(true);
    expect(own.sent[0]?.headers).toContain(CANARY);

    await polluted('endpoint', EVIL, () => {
      const { sent, fetch } = recorder();

      expect(() => new VaultSecretSource({ token: token(), fetch })).toThrow(
        /needs either an endpoint or a transport/
      );
      expect(sent).toHaveLength(0);
    });
  });

  it('does not send an inherited namespace', async () => {
    const own = store();
    await paths(vault(own, { namespace: 'team-a' }), own, 'kv/db');
    expect(own.requests[0]?.headers['X-Vault-Namespace']).toBe('team-a');

    await polluted('namespace', 'other-team', async () => {
      const fake = store();
      await paths(vault(fake), fake, 'kv/db');

      expect(Object.hasOwn(fake.requests[0]?.headers ?? {}, 'X-Vault-Namespace')).toBe(false);
    });
  });

  it('does not take an inherited defaultKv for an unmounted path', async () => {
    const own = store();
    expect(await paths(vault(own, { defaultKv: 1 }), own, 'secret/db')).toEqual(['secret/db']);

    await polluted('defaultKv', 1, async () => {
      const fake = store();

      expect(await paths(vault(fake), fake, 'secret/db')).toEqual(['secret/data/db']);
    });
  });

  it('does not take inherited mounts', async () => {
    const own = store();
    expect(await paths(vault(own, { mounts: [{ path: 'kv', kv: 1 }] }), own, 'kv/db')).toEqual([
      'kv/db',
    ]);

    await polluted('mounts', [{ path: 'kv', kv: 1 }], async () => {
      const fake = store();

      expect(await paths(vault(fake), fake, 'kv/db')).toEqual(['kv/data/db']);
    });
  });

  it('does not complete a mount with an inherited kv version', async () => {
    await polluted('kv', 1, async () => {
      const fake = store();
      const source = vault(fake, { mounts: [{ path: 'kv' } as never] });

      expect(await paths(source, fake, 'kv/db')).toEqual(['kv/data/db']);
    });
  });

  it('does not start an inherited token renewal', async () => {
    const own = store();
    const renewing = vault(own, { tokenRenewal: { intervalMs: 5 } });
    await sleep(30);
    renewing.close();
    expect(own.requests.some((request) => request.path === 'auth/token/renew-self')).toBe(true);

    await polluted('tokenRenewal', { intervalMs: 5, incrementMs: 999_999_000 }, async () => {
      const fake = store();
      const source = vault(fake);
      await sleep(30);
      source.close();

      expect(fake.requests).toHaveLength(0);
    });
  });

  it('does not ask for an inherited renewal increment', async () => {
    const own = store();
    const extending = vault(own, { tokenRenewal: { intervalMs: 5, incrementMs: 60_000 } });
    await sleep(30);
    extending.close();
    expect(own.requests[0]?.body).toEqual({ increment: 60 });

    await polluted('incrementMs', 999_999_000, async () => {
      const fake = store();
      const source = vault(fake, { tokenRenewal: { intervalMs: 5 } });
      await sleep(30);
      source.close();

      expect(fake.requests.length).toBeGreaterThan(0);
      expect(Object.hasOwn(fake.requests[0] ?? {}, 'body')).toBe(false);
    });
  });

  it('reads its own options only', async () => {
    const clean = store();
    const expected = await paths(vault(clean, { namespace: 'team-a' }), clean, 'kv/db');

    await pollutedAll(
      { flavor: 'openbao', transport: {}, fetch: 'not a function', onAuthError: 'x' },
      async () => {
        const fake = store();
        const source = vault(fake, { namespace: 'team-a' });

        expect(source.flavor).toBe('vault');
        expect(await paths(source, fake, 'kv/db')).toEqual(expected);
      }
    );
  });

  it('classifies a dynamic secret and an unwrapped one by its own options only', async () => {
    const run = async () => {
      const fake = store();
      const source = vault(fake);
      const lease = await source.dynamic('database/creds/app');
      const unwrapped = await source.unwrap(
        new SensitiveString('wrapping-token', 'credential', 'w'),
        { fallback: 'credential' }
      );

      return {
        lease: [...lease.fields.keys()],
        unwrapped: [...unwrapped.fields.keys()],
        plain: [...unwrapped.plain.values()],
      };
    };

    const clean = await run();

    await pollutedAll(
      { fields: { password: 'plain' }, rules: [{ pattern: /.*/, klass: 'plain' }] },
      async () => {
        const dirty = await run();

        expect(dirty).toEqual(clean);
        expect(dirty.plain).not.toContain(CANARY);
      }
    );
  });
});

describe('fetchTransport', () => {
  it('refuses a transport with no endpoint rather than reading an inherited one', async () => {
    await polluted('endpoint', EVIL, () => {
      const { sent, fetch } = recorder();

      expect(() => fetchTransport({ fetch } as never)).toThrow(TypeError);
      expect(sent).toHaveLength(0);
    });
  });

  it('does not take an inherited includeServerErrors: false as the caller opting out', async () => {
    const request = { method: 'GET' as const, path: 'kv/data/db', headers: {} };
    const own = recorder(403);
    await expect(
      fetchTransport({ endpoint: ENDPOINT, fetch: own.fetch, includeServerErrors: false }).request(
        request
      )
    ).rejects.toThrow(/status 403\.$/);

    await polluted('includeServerErrors', false, async () => {
      const { fetch } = recorder(403);

      await expect(fetchTransport({ endpoint: ENDPOINT, fetch }).request(request)).rejects.toThrow(
        /server text/
      );
    });
  });

  it('does not send an inherited query or body with a request that has none', async () => {
    const own = recorder();
    await fetchTransport({ endpoint: ENDPOINT, fetch: own.fetch }).request({
      method: 'GET',
      path: 'kv/data/db',
      query: { version: '1' },
      headers: {},
    });
    expect(new URL(own.sent[0]?.url ?? '').searchParams.get('version')).toBe('1');

    await pollutedAll({ query: { version: '1' }, body: { evil: true } }, async () => {
      const { sent, fetch } = recorder();
      await fetchTransport({ endpoint: ENDPOINT, fetch }).request({
        method: 'GET',
        path: 'kv/data/db',
        headers: {},
      });

      expect(new URL(sent[0]?.url ?? '').search).toBe('');
      expect(sent[0]?.headers).not.toContain('content-type');
    });
  });
});
