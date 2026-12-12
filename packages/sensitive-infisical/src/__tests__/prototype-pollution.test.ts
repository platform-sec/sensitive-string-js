/**
 * A polluted `Object.prototype` must not change where the token goes or what
 * is read with it.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value: an `endpoint` that receives the machine identity token, a
 * project or an environment that a path is read from, or imports pulled in
 * from folders the classification never described. Each test starts with the own-field
 * control, so a test that passes because the option is never read fails.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { SecretPayloadError } from '@platform-sec/sensitive-string-secrets';
import { describe, expect, it } from 'vitest';

import { InfisicalSecretSource } from '../source.js';
import { DEFAULT_ENDPOINT, fetchTransport } from '../transport.js';
import { FakeTransport, entry, secretsBody, source } from './fake-transport.js';

const CANARY = 'LEAKED_SECRET_pollution_infisical_8u9i';
const INHERITED = 'INHERITED_pollution_infisical_value';
const CONTEXT = { name: 'pollution-test' };
const EVIL = 'https://evil.example';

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
function recorder(status = 200, delayMs = 0) {
  const sent: Sent[] = [];
  const fetch = async (url: string | URL | Request, init?: RequestInit): Promise<Response> => {
    sent.push({
      url: url instanceof Request ? url.url : url.toString(),
      headers: JSON.stringify(init?.headers ?? {}),
    });

    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }

    return status === 200
      ? new Response(JSON.stringify({ secrets: [{ secretKey: 'API_KEY', secretValue: 'value' }] }))
      : new Response(JSON.stringify({ message: 'server text' }), { status });
  };

  return { sent, fetch };
}

function token(): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'infisical-token');
}

/** The keys a load returned, or the name of what it threw. */
function load(source: InfisicalSecretSource, path = 'prod/db'): Promise<unknown> {
  return source.getAll(path, { fallback: 'credential' }).then(
    (record) => record.keys,
    (error: unknown) => (error instanceof Error ? error.name : 'thrown')
  );
}

/** The token never went to the attacker's host. */
function assertNotSentToEvil(sent: readonly Sent[]): void {
  expect(sent.length).toBeGreaterThan(0);

  for (const request of sent) {
    expect(request.url.startsWith(EVIL)).toBe(false);
  }
}

describe('InfisicalSecretSource', () => {
  it('does not send the token to an inherited endpoint', async () => {
    const own = recorder();
    await load(
      new InfisicalSecretSource({
        token: token(),
        projectId: 'proj',
        endpoint: EVIL,
        fetch: own.fetch,
      })
    );
    expect(own.sent[0]?.url.startsWith(EVIL)).toBe(true);
    expect(own.sent[0]?.headers).toContain(CANARY);

    await polluted('endpoint', EVIL, async () => {
      const { sent, fetch } = recorder();
      await load(new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch }));

      assertNotSentToEvil(sent);
      expect(sent[0]?.url.startsWith(DEFAULT_ENDPOINT)).toBe(true);
    });
  });

  it('does not read from an inherited projectId', async () => {
    const own = recorder();
    await load(new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch: own.fetch }));
    expect(new URL(own.sent[0]?.url ?? '').searchParams.get('workspaceId')).toBe('proj');

    await polluted('projectId', 'other-project', async () => {
      const { sent, fetch } = recorder();

      expect(await load(new InfisicalSecretSource({ token: token(), fetch }))).toBe('TypeError');
      expect(sent).toHaveLength(0);
    });
  });

  it('does not read a path against an inherited environment', async () => {
    const own = recorder();
    await load(
      new InfisicalSecretSource({
        token: token(),
        projectId: 'proj',
        environment: 'dev',
        fetch: own.fetch,
      })
    );
    expect(new URL(own.sent[0]?.url ?? '').searchParams.get('environment')).toBe('dev');

    await polluted('environment', 'dev', async () => {
      const { sent, fetch } = recorder();
      await load(new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch }));

      expect(new URL(sent[0]?.url ?? '').searchParams.get('environment')).toBe('prod');
    });
  });

  it('does not take an inherited includeImports as the caller asking for imports', async () => {
    const own = recorder();
    await load(
      new InfisicalSecretSource({
        token: token(),
        projectId: 'proj',
        includeImports: true,
        fetch: own.fetch,
      })
    );
    expect(new URL(own.sent[0]?.url ?? '').searchParams.get('include_imports')).toBe('true');

    await polluted('includeImports', true, async () => {
      const { sent, fetch } = recorder();
      await load(new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch }));

      expect(new URL(sent[0]?.url ?? '').searchParams.get('include_imports')).toBe('false');
    });
  });

  it('reads its own options only', async () => {
    const clean = recorder();
    const expected = await load(
      new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch: clean.fetch })
    );

    await pollutedAll(
      {
        transport: {},
        cache: { ttl: 0 },
        onLoad: 'not a function',
        timeoutMs: 1,
        includeServerErrors: false,
      },
      async () => {
        const { sent, fetch } = recorder();
        const result = await load(
          new InfisicalSecretSource({ token: token(), projectId: 'proj', fetch })
        );

        expect(result).toEqual(expected);
        expect(sent.map((request) => request.url)).toEqual(clean.sent.map((r) => r.url));
      }
    );
  });
});

describe('fetchTransport', () => {
  const request = { path: 'api/v3/secrets/raw', query: {}, headers: {} };

  it('does not send a request to an inherited endpoint', async () => {
    const own = recorder();
    await fetchTransport({ endpoint: EVIL, fetch: own.fetch }).request(request);
    expect(own.sent[0]?.url.startsWith(EVIL)).toBe(true);

    await polluted('endpoint', EVIL, async () => {
      const { sent, fetch } = recorder();
      await fetchTransport({ fetch }).request({
        ...request,
        headers: { authorization: `Bearer ${CANARY}` },
      });

      assertNotSentToEvil(sent);
    });
  });

  it('does not take an inherited includeServerErrors: false as the caller opting out', async () => {
    const own = recorder(403);
    await expect(
      fetchTransport({ fetch: own.fetch, includeServerErrors: false }).request(request)
    ).rejects.toThrow(/status 403\.$/);

    await polluted('includeServerErrors', false, async () => {
      const { fetch } = recorder(403);

      await expect(fetchTransport({ fetch }).request(request)).rejects.toThrow(/server text/);
    });
  });

  it('does not take an inherited timeout', async () => {
    await polluted('timeoutMs', 1, async () => {
      const { fetch } = recorder(200, 20);

      await expect(fetchTransport({ fetch }).request(request)).resolves.toMatchObject({
        status: 200,
      });
    });
  });
});

describe('InfisicalSecretSource responses', () => {
  const answering = (body: unknown) => source(FakeTransport.of({ 'prod/app': { body } }));

  it('refuses a body with no secrets array rather than taking an inherited one', async () => {
    const own = await answering(secretsBody(entry('DB_PASSWORD', CANARY))).getAll('app', {
      fallback: 'credential',
    });
    expect(own.fields.get('DB_PASSWORD')?.reveal(CONTEXT)).toBe(CANARY);

    await polluted('secrets', [{ secretKey: 'DB_PASSWORD', secretValue: INHERITED }], async () => {
      await expect(answering({}).getAll('app', { fallback: 'credential' })).rejects.toThrow(
        SecretPayloadError
      );
    });
  });

  it('refuses an entry with no secretKey rather than filing it under an inherited one', async () => {
    const body = { secrets: [{ secretValue: CANARY }] };
    const options = { fields: { PUBLIC_URL: 'plain' as const }, fallback: 'credential' as const };

    await expect(answering(body).getAll('app', options)).rejects.toThrow(SecretPayloadError);

    await polluted('secretKey', 'PUBLIC_URL', async () => {
      const error = await answering(body)
        .getAll('app', options)
        .catch((caught: unknown) => caught);

      expect(error).toBeInstanceOf(SecretPayloadError);
      expect(String((error as Error).message)).not.toContain(CANARY);
    });
  });

  it('does not take an inherited secretValue for an entry without one', async () => {
    const body = { secrets: [{ secretKey: 'DB_PASSWORD' }] };
    const own = await answering(secretsBody(entry('DB_PASSWORD', CANARY))).getAll('app', {
      fallback: 'credential',
    });
    expect(own.fields.get('DB_PASSWORD')?.reveal(CONTEXT)).toBe(CANARY);

    await polluted('secretValue', INHERITED, async () => {
      const record = await answering(body).getAll('app', { fallback: 'credential' });

      expect(record.fields.has('DB_PASSWORD')).toBe(false);
      expect(record.keys).toEqual(['DB_PASSWORD']);
    });
  });
});
