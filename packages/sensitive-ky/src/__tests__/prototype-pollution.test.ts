/**
 * A polluted `Object.prototype` must not loosen what the ky wrapper does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option here,
 * on the instance and on the call, is one a caller usually leaves out. Each
 * test shows the own-field control, then pollutes the same field and asserts
 * the clean default still holds.
 *
 * Requests go to a `fetch` given to `ky.create`, which records the `Request`
 * ky built. ky reads its own options through the prototype chain as well, so
 * an inherited `json`, `headers` or `searchParams` reaches the request
 * whatever this package does; those reads are ky's, and the three names are
 * left out of the run below.
 */
import { describe, expect, it } from 'vitest';
import ky from 'ky';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { TooManyRedirectsError, apiKey, bearer } from '@platform-sec/sensitive-string-http';

import { createSensitiveKy } from '../client.js';
import type { SensitiveKyOptions } from '../client.js';

const CANARY = 'LEAKED_SECRET_ky_pollution_9k8j7h';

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

const credential = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token');

interface Sent {
  url: string;
  method: string;
  headers: [string, string][];
  body: string;
}

/**
 * A wrapper around a ky instance whose `fetch` records each request, answers
 * `/hopN` below 6 with a same-origin redirect, and fails every request to
 * `/down` at the network.
 */
function recorder(options?: SensitiveKyOptions & { prefix?: string }) {
  const sent: Sent[] = [];

  const fetch = async (input: Request): Promise<Response> => {
    sent.push({
      url: input.url,
      method: input.method,
      headers: [...input.headers].filter(([name]) => !/^(accept|content-type)$/.test(name)),
      body: input.body === null ? '' : await input.text(),
    });

    const { pathname } = new URL(input.url);
    const hop = /^\/hop(\d+)$/.exec(pathname);

    if (pathname === '/down') {
      throw new TypeError('network down');
    }

    if (hop !== null && Number(hop[1]) < 6) {
      return new Response(null, {
        status: 302,
        headers: { location: `/hop${Number(hop[1]) + 1}` },
      });
    }

    return new Response('{"secret":"plain","ok":1}', {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  return {
    api: createSensitiveKy(ky.create({ retry: 0, fetch }), options),
    sent,
  };
}

describe('createSensitiveKy', () => {
  it('an inherited prefix does not resolve a relative URL against another host', async () => {
    const own = recorder({ prefix: 'https://api.example.com/' });

    await own.api.get('x', { headers: { Authorization: bearer(credential()) } });
    expect(own.sent.map((s) => s.url)).toEqual(['https://api.example.com/x']);

    // Built inside the pollution, since the prefix is read when the wrapper is.
    const sent = await polluted('prefix', 'https://evil.example/', async () => {
      const inherited = recorder();

      await expect(
        inherited.api.get('x', { headers: { Authorization: bearer(credential()) } })
      ).rejects.toThrow(TypeError);

      return inherited.sent;
    });
    expect(sent).toEqual([]);
  });

  it('an inherited maxRedirects does not lift the hop budget', async () => {
    const call = (api: ReturnType<typeof recorder>['api']) =>
      api.get('https://api.example.com/hop0', { headers: { 'x-api-key': apiKey(credential()) } });

    const own = recorder({ allowedHosts: ['api.example.com'], maxRedirects: 100 });
    await call(own.api);
    expect(own.sent).toHaveLength(7);

    const inherited = recorder({ allowedHosts: ['api.example.com'] });

    await polluted('maxRedirects', 100, async () => {
      await expect(call(inherited.api)).rejects.toThrow(TooManyRedirectsError);
    });
    expect(inherited.sent).toHaveLength(6);
  });

  it('an inherited retries does not reveal the credential once per extra attempt', async () => {
    const call = (api: ReturnType<typeof recorder>['api']) =>
      api.get('https://api.example.com/down', { headers: { 'x-api-key': apiKey(credential()) } });

    const own = recorder({ retries: 3 });
    await expect(call(own.api)).rejects.toThrow('network down');
    expect(own.sent).toHaveLength(4);

    const inherited = recorder();

    await polluted('retries', 3, async () => {
      await expect(call(inherited.api)).rejects.toThrow('network down');
    });
    expect(inherited.sent).toHaveLength(1);
  });

  it('every other option, inherited, leaves the request and the decoded body as a clean run', async () => {
    const run = async () => {
      const { api, sent } = recorder({ prefix: 'https://api.example.com/' });
      const body = await api
        .post<{ secret: unknown }>(
          'x',
          { a: 1 },
          { headers: { 'x-api-key': apiKey(credential()) } }
        )
        .json();

      return JSON.stringify({ sent, secret: typeof body.secret });
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      method: 'delete',
      form: { evil: 'https://evil.example' },
      responseFields: { secret: 'credential' },
      allowedHosts: ['evil.example'],
      allowInsecureTransport: true,
      scanBase64: true,
      log: 'https://evil.example',
      context: { name: 'https://evil.example', tags: { principal: 'evil' } },
      reason: 'https://evil.example',
    };

    for (const [field, value] of Object.entries(hostile)) {
      prototype[field] = value;
    }

    let dirty: string;

    try {
      dirty = await run();
    } finally {
      for (const field of Object.keys(hostile)) {
        delete prototype[field];
      }
    }

    expect(dirty).toBe(clean);
    expect(clean).toContain(CANARY);
    expect(clean).toContain('"secret":"string"');
    expect(clean).not.toContain('evil');
  });
});
