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
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { describe, expect, it } from 'vitest';

import { VaultSecretSource } from '../source.js';
import type { VaultSecretSourceOptions } from '../source.js';
import { fetchTransport } from '../transport.js';
import type { VaultRequest, VaultResponse, VaultTransport } from '../transport.js';
import { FakeTransport, dynamicBody, kvV1Body, kvV2Body } from './fake-transport.js';

const CANARY = 'LEAKED_SECRET_pollution_vault_3e4r';
const INHERITED = 'INHERITED_pollution_vault_value';
const CONTEXT = { name: 'pollution-test' };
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

describe('VaultSecretSource responses', () => {
  const NO_BODY = Symbol('no body');

  /**
   * A transport answering every request from `reply`, with the response built
   * before any pollution. `NO_BODY` leaves `body` out, as a caller's transport
   * may for an empty response.
   */
  function answering(reply: (request: VaultRequest) => unknown) {
    const requests: VaultRequest[] = [];
    const transport: VaultTransport = {
      request: (request) => {
        requests.push(request);
        const body = reply(request);

        return Promise.resolve(
          (body === NO_BODY ? { status: 200 } : { status: 200, body }) as VaultResponse
        );
      },
    };

    return { transport, requests };
  }

  const over = (transport: VaultTransport, options: Partial<VaultSecretSourceOptions> = {}) =>
    new VaultSecretSource({ transport, token: token(), cache: { ttl: 0 }, ...options });

  const kv = (body: unknown) =>
    over(answering(() => body).transport, { mounts: [{ path: 'kv', kv: 2 }] });
  const kv1 = (body: unknown) =>
    over(answering(() => body).transport, { mounts: [{ path: 'kv', kv: 1 }] });
  const readAll = (source: VaultSecretSource) => source.getAll('kv/db', { fallback: 'credential' });

  /** `run` refuses under `field`, and not with the inherited value in its message. */
  async function refusedUnder(field: string, value: unknown, run: () => Promise<unknown>) {
    await expect(run()).rejects.toThrow(SecretPayloadError);

    await polluted(field, value, async () => {
      const error = await run().catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(INHERITED);
    });
  }

  it("reads a KV body's own data", async () => {
    const v2 = await readAll(kv(kvV2Body({ password: CANARY })));
    expect(v2.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);

    const v1 = await readAll(kv1(kvV1Body({ password: CANARY })));
    expect(v1.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);
  });

  it('refuses a KV body with no data rather than an inherited map', async () => {
    const empty = kv({ request_id: 'a1b2' });
    await refusedUnder('data', { data: { password: INHERITED }, metadata: { version: 1 } }, () =>
      readAll(empty)
    );

    const emptyV1 = kv1({ request_id: 'a1b2', lease_duration: 2_764_800 });
    await refusedUnder('data', { password: INHERITED }, () => readAll(emptyV1));
  });

  it('refuses a KV v2 body with no inner data rather than an inherited map', async () => {
    const metadataOnly = kv({ data: { metadata: { version: 3 } } });

    await refusedUnder('data', { password: INHERITED }, () => readAll(metadataOnly));
  });

  it('reads a response without a body as no body, not as an inherited one', async () => {
    const bodiless = kv(NO_BODY);

    await refusedUnder('body', kvV2Body({ password: INHERITED }), () => readAll(bodiless));
  });

  describe('dynamic()', () => {
    const lease = (body: unknown) => {
      const answered = answering((request) => (request.path === 'database/creds/app' ? body : {}));

      return { ...answered, source: over(answered.transport) };
    };

    it('refuses a lease response with no data rather than inherited credential fields', async () => {
      const own = await lease(dynamicBody({ password: CANARY })).source.dynamic(
        'database/creds/app'
      );
      expect(own.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);

      const { source: empty } = lease({ lease_id: 'database/creds/app/1', lease_duration: 60 });
      await refusedUnder('data', { password: INHERITED }, () =>
        empty.dynamic('database/creds/app')
      );
    });

    it('does not take an inherited renewable as permission to extend the lease', async () => {
      const own = await lease(
        dynamicBody({ password: CANARY }, { renewable: true })
      ).source.dynamic('database/creds/app');
      expect(own.renewable).toBe(true);
      expect(own.fields.get('password')?.isRenewable()).toBe(true);

      const { source: silent } = lease({
        data: { password: CANARY },
        lease_id: 'database/creds/app/1',
        lease_duration: 60,
      });

      await polluted('renewable', true, async () => {
        const read = await silent.dynamic('database/creds/app');

        expect(read.renewable).toBe(false);
        expect(read.fields.get('password')?.isRenewable()).toBe(false);
      });
    });

    it('does not take an inherited lease_id as the lease to renew and revoke', async () => {
      const own = lease(dynamicBody({ password: CANARY }, { leaseId: 'database/creds/app/1' }));
      const read = await own.source.dynamic('database/creds/app');
      expect(read.leaseId).toBe('database/creds/app/1');

      const leaseless = lease({ data: { password: CANARY }, lease_duration: 60, renewable: false });

      await polluted('lease_id', 'other/creds/admin/9', async () => {
        const served = await leaseless.source.dynamic('database/creds/app');
        await served.revoke();

        expect(served.leaseId).toBe('');
        expect(served.ttlRemaining()).toBeUndefined();
        expect(leaseless.requests.at(-1)?.body).toEqual({ lease_id: '' });
      });
    });

    it('extends nothing on a renewal answered without a duration', async () => {
      const renewal = (reply: unknown) => {
        const answered = answering((request) =>
          request.path === 'sys/leases/renew'
            ? reply
            : dynamicBody({ password: CANARY }, { leaseDuration: 60 })
        );

        return over(answered.transport).dynamic('database/creds/app');
      };

      const own = await renewal({ lease_duration: 120 });
      expect(await own.renew()).toBe(120_000);

      const silent = await renewal({ lease_id: 'database/creds/app-readonly/abc123' });
      const bodiless = await renewal(NO_BODY);

      await polluted('lease_duration', 30 * 86_400, async () => {
        expect(await silent.renew()).toBeUndefined();
        expect(silent.ttlRemaining()).toBeLessThanOrEqual(60_000);
      });

      await polluted('body', { lease_duration: 30 * 86_400 }, async () => {
        expect(await bodiless.renew()).toBeUndefined();
        expect(bodiless.ttlRemaining()).toBeLessThanOrEqual(60_000);
      });
    });
  });

  describe('getWrapped() and unwrap()', () => {
    const wrapped = (body: unknown) => over(answering(() => body).transport);
    const wrap = (source: VaultSecretSource) => source.getWrapped('kv/db', 60);

    it('reads its own wrapping token', async () => {
      const own = await wrap(wrapped({ wrap_info: { token: CANARY, ttl: 60 } }));

      expect(own.token.reveal(CONTEXT)).toBe(CANARY);
    });

    it('refuses a response that came back unwrapped rather than an inherited token', async () => {
      // What Vault sends when wrapping was not applied, and the same with the
      // field left out, as a proxy that rewrites the body may.
      const unwrapped = wrapped({ ...(kvV2Body({ password: CANARY }) as object), wrap_info: null });
      const without = wrapped(kvV2Body({ password: CANARY }));
      const inherited = { token: INHERITED, ttl: 60 };

      await refusedUnder('wrap_info', inherited, () => wrap(unwrapped));
      await refusedUnder('wrap_info', inherited, () => wrap(without));
    });

    it('refuses wrap_info with no token rather than an inherited one', async () => {
      const tokenless = wrapped({ wrap_info: { ttl: 60 } });

      await refusedUnder('token', INHERITED, () => wrap(tokenless));
    });

    it('refuses a wrapping response without a body rather than an inherited one', async () => {
      const bodiless = wrapped(NO_BODY);

      await refusedUnder('body', { wrap_info: { token: INHERITED } }, () => wrap(bodiless));
    });

    it('refuses an unwrap with no data rather than an inherited map', async () => {
      const wrapToken = new SensitiveString(CANARY, 'credential', 'wrapping-token');
      const unwrap = (body: unknown) => () =>
        wrapped(body).unwrap(wrapToken, { fallback: 'credential' });

      const own = await unwrap({ data: { password: CANARY } })();
      expect(own.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);

      await refusedUnder('data', { password: INHERITED }, unwrap({ request_id: 'e5f6' }));
      await refusedUnder('body', { data: { password: INHERITED } }, unwrap(NO_BODY));
    });
  });
});
