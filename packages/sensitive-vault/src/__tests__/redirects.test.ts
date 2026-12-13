import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';

import { VaultRedirectError, fetchTransport } from '../transport.js';
import { VaultSecretSource } from '../source.js';

/**
 * Redirects through the default transport, against two local servers on two
 * origins.
 *
 * Node's `fetch` follows a cross-origin redirect and sends `X-Vault-Token` to
 * the new host, since only `Authorization` is stripped there. The transport
 * follows redirects itself instead: within the origin, and to a host the
 * caller listed. `other` stands for the host nobody named, and what it
 * receives is the assertion.
 */

const TOKEN = 'LEAKED_TOKEN_vault_redirect';

interface Seen {
  readonly method: string | undefined;
  readonly path: string;
  readonly token: string | undefined;
  readonly body: string;
}

function server(handle: (request: IncomingMessage, response: ServerResponse) => void): {
  server: Server;
  seen: Seen[];
} {
  const seen: Seen[] = [];
  const made = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk: Buffer) => {
      body += chunk.toString();
    });
    request.on('end', () => {
      const token = request.headers['x-vault-token'];
      seen.push({
        method: request.method,
        path: request.url ?? '',
        token: typeof token === 'string' ? token : undefined,
        body,
      });
      handle(request, response);
    });
  });

  return { server: made, seen };
}

function listen(made: Server): Promise<string> {
  return new Promise((resolve) => {
    made.listen(0, '127.0.0.1', () => {
      const address = made.address();
      resolve(typeof address === 'object' && address !== null ? `127.0.0.1:${address.port}` : '');
    });
  });
}

let redirectTo: (request: IncomingMessage) => { status: number; location?: string } = () => ({
  status: 200,
});

const origin = server((request, response) => {
  const path = request.url ?? '';

  if (path.startsWith('/v1/landed')) {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end('{"data":{"ok":true}}');
    return;
  }

  const { status, location } = redirectTo(request);
  response.writeHead(status, location === undefined ? {} : { location });
  response.end(status === 200 ? '{"data":{"ok":true}}' : '');
});

const other = server((_request, response) => {
  response.writeHead(200, { 'content-type': 'application/json' });
  response.end('{"data":{"ok":true}}');
});

let originHost = '';
let otherHost = '';

beforeAll(async () => {
  originHost = await listen(origin.server);
  otherHost = await listen(other.server);
});

afterAll(() => {
  origin.server.close();
  other.server.close();
});

afterEach(() => {
  origin.seen.length = 0;
  other.seen.length = 0;
  redirectTo = () => ({ status: 200 });
});

function transport(allowedRedirectHosts?: string[]) {
  return fetchTransport({
    endpoint: `http://${originHost}`,
    ...(allowedRedirectHosts === undefined ? {} : { allowedRedirectHosts }),
  });
}

const GET = { method: 'GET', path: 'kv/data/x', headers: { 'X-Vault-Token': TOKEN } } as const;

describe('a redirect to another origin', () => {
  it('is refused before a request reaches it', async () => {
    redirectTo = () => ({ status: 307, location: `http://${otherHost}/v1/stolen?q=1` });

    const error = await transport()
      .request(GET)
      .catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(VaultRedirectError);
    expect((error as VaultRedirectError).status).toBe(307);
    expect(String(error)).toContain(otherHost);
    expect(String(error)).not.toContain(TOKEN);
    expect(String(error)).not.toContain('stolen');
    expect(other.seen).toEqual([]);
  });

  it.each([301, 302, 303, 308])('is refused for a %i too', async (status) => {
    redirectTo = () => ({ status, location: `http://${otherHost}/v1/stolen` });

    await expect(transport().request(GET)).rejects.toThrow(VaultRedirectError);
    expect(other.seen).toEqual([]);
  });

  it('is refused for the same host under another port', async () => {
    const [hostname] = originHost.split(':');
    redirectTo = () => ({ status: 307, location: `http://${hostname ?? ''}:1/v1/landed` });

    await expect(transport().request(GET)).rejects.toThrow(VaultRedirectError);
  });

  it('is followed to a host listed in allowedRedirectHosts, with the token', async () => {
    redirectTo = () => ({ status: 307, location: `http://${otherHost}/v1/landed` });

    const response = await transport([otherHost]).request(GET);

    expect(response.status).toBe(200);
    expect(other.seen).toEqual([expect.objectContaining({ path: '/v1/landed', token: TOKEN })]);
  });

  it('is followed through the source when it names the host', async () => {
    redirectTo = () => ({ status: 307, location: `http://${otherHost}/v1/landed` });

    const allowed = new VaultSecretSource({
      endpoint: `http://${originHost}`,
      token: new SensitiveString(TOKEN, 'credential', 'vault-token'),
      allowedRedirectHosts: [otherHost],
    });
    const refused = new VaultSecretSource({
      endpoint: `http://${originHost}`,
      token: new SensitiveString(TOKEN, 'credential', 'vault-token'),
    });

    await expect(refused.renewToken()).rejects.toThrow(VaultRedirectError);
    expect(other.seen).toEqual([]);

    await allowed.renewToken();
    expect(other.seen).toEqual([expect.objectContaining({ token: TOKEN })]);
  });
});

describe('a redirect within the origin', () => {
  it('is followed', async () => {
    redirectTo = () => ({ status: 307, location: '/v1/landed' });

    const response = await transport().request(GET);

    expect(response.body).toEqual({ data: { ok: true } });
    expect(origin.seen.map(({ path }) => path)).toEqual(['/v1/kv/data/x', '/v1/landed']);
  });

  it('keeps the method and body on a 307, and drops both on a 303', async () => {
    const post = { ...GET, method: 'POST', body: { increment: 1 } } as const;

    redirectTo = () => ({ status: 307, location: '/v1/landed' });
    await transport().request(post);
    redirectTo = () => ({ status: 303, location: '/v1/landed' });
    await transport().request(post);

    expect(origin.seen.map(({ method, path, body }) => [method, path, body])).toEqual([
      ['POST', '/v1/kv/data/x', '{"increment":1}'],
      ['POST', '/v1/landed', '{"increment":1}'],
      ['POST', '/v1/kv/data/x', '{"increment":1}'],
      ['GET', '/v1/landed', ''],
    ]);
  });

  it('follows five hops and refuses a sixth', async () => {
    let left = 5;
    redirectTo = () => {
      left -= 1;
      return { status: 307, location: left === 0 ? '/v1/landed' : '/v1/again' };
    };

    await expect(transport().request(GET)).resolves.toMatchObject({ status: 200 });
    expect(origin.seen).toHaveLength(6);

    origin.seen.length = 0;
    redirectTo = () => ({ status: 307, location: '/v1/again' });

    await expect(transport().request(GET)).rejects.toThrow(/after 5 redirects/);
    expect(origin.seen).toHaveLength(6);
  });

  it('turns a POST into a GET on a 301 or 302, and keeps a PUT, as fetch does', async () => {
    const post = { ...GET, method: 'POST', body: { increment: 1 } } as const;
    const put = { ...GET, method: 'PUT', body: { increment: 1 } } as const;

    for (const status of [301, 302]) {
      redirectTo = () => ({ status, location: '/v1/landed' });
      await transport().request(post);
      await transport().request(put);
    }

    expect(
      origin.seen.filter(({ path }) => path === '/v1/landed').map(({ method }) => method)
    ).toEqual(['GET', 'PUT', 'GET', 'PUT']);
  });

  it('refuses a location with credentials, quoting neither its path nor its query', async () => {
    redirectTo = () => ({
      status: 307,
      location: `http://user:pw@${originHost}/v1/landed?q=QUERY_CANARY_r7`,
    });

    const error = await transport()
      .request(GET)
      .catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(VaultRedirectError);
    expect(String(error)).toMatch(/credentials/);
    expect(String(error)).not.toContain('QUERY_CANARY_r7');
    expect(String(error)).not.toContain('pw');
  });

  it('refuses a location that does not parse, without quoting it', async () => {
    redirectTo = () => ({ status: 307, location: 'http://[PARSE_CANARY' });

    const error = await transport()
      .request(GET)
      .catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(VaultRedirectError);
    expect(String(error)).toMatch(/no location that parses/);
    expect(String(error)).not.toContain('PARSE_CANARY');
  });

  it('is refused when it names no location', async () => {
    redirectTo = () => ({ status: 302 });

    await expect(transport().request(GET)).rejects.toThrow(/no location/);
  });
});

describe('a listed host', () => {
  /** A fetch that answers the first request with a redirect and records each URL. */
  function stubFetch(location: string) {
    const urls: string[] = [];
    const fetch = (input: URL | string | Request): Promise<Response> => {
      urls.push(input instanceof URL ? input.href : typeof input === 'string' ? input : input.url);
      return Promise.resolve(
        urls.length === 1
          ? new Response(null, { status: 307, headers: { location } })
          : new Response('{"data":{}}', { status: 200 })
      );
    };

    return { urls, fetch };
  }

  it('is refused over http from an https endpoint, where the token would be cleartext', async () => {
    for (const [location, listed] of [
      ['http://vault-2.internal:8200/v1/x', 'vault-2.internal:8200'],
      ['http://vault-2.internal/v1/x', 'vault-2.internal'],
    ] as const) {
      const { urls, fetch } = stubFetch(location);
      const listedTransport = fetchTransport({
        endpoint: 'https://vault-1.internal:8200',
        fetch,
        allowedRedirectHosts: [listed],
      });

      await expect(listedTransport.request(GET)).rejects.toThrow(/over http/);
      expect(urls).toHaveLength(1);
    }
  });

  it('is followed over the endpoint scheme', async () => {
    const { urls, fetch } = stubFetch('https://vault-2.internal:8200/v1/x');
    const listedTransport = fetchTransport({
      endpoint: 'https://vault-1.internal:8200',
      fetch,
      allowedRedirectHosts: ['vault-2.internal:8200'],
    });

    await expect(listedTransport.request(GET)).resolves.toMatchObject({ status: 200 });
    expect(urls).toEqual([
      'https://vault-1.internal:8200/v1/kv/data/x',
      'https://vault-2.internal:8200/v1/x',
    ]);
  });

  it("is checked against a bound token's destinations, and audited under the hop's host", async () => {
    redirectTo = () => ({ status: 307, location: `http://${otherHost}/v1/landed` });

    const bound = (hosts: string[]) =>
      new VaultSecretSource({
        endpoint: `http://${originHost}`,
        token: new SensitiveString(TOKEN, 'credential', 'vault-token', {
          destinations: { hosts },
        }),
        allowedRedirectHosts: [otherHost],
      });
    const tags: Record<string, unknown>[] = [];
    const audited = (call: () => Promise<unknown>) =>
      withRevealContext(
        {
          name: 'redirects',
          auditReveal: (_value, _details, context: RevealContext) => {
            tags.push({ ...context.tags });
          },
        },
        call
      );

    await expect(audited(() => bound([originHost]).renewToken())).rejects.toThrow(
      DestinationRestrictedError
    );
    expect(other.seen).toEqual([]);

    tags.length = 0;
    await audited(() => bound([originHost, otherHost]).renewToken());

    expect(other.seen).toEqual([expect.objectContaining({ token: TOKEN })]);
    expect(tags.map((each) => each['host'])).toEqual([originHost, otherHost]);
  });
});

describe('allowedRedirectHosts', () => {
  it.each(['https://vault-2.internal', 'vault-2.internal/v1', 'user@vault-2.internal', ''])(
    'refuses %j at construction',
    (entry) => {
      expect(() => transport([entry])).toThrow(TypeError);
    }
  );

  it('refuses a list that is not an array', () => {
    expect(() =>
      fetchTransport({
        endpoint: 'http://vault.internal',
        allowedRedirectHosts: 'vault-2.internal' as unknown as string[],
      })
    ).toThrow(/a list of hosts/);
  });
});
