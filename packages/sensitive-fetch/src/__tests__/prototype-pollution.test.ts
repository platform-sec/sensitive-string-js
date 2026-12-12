/**
 * A polluted `Object.prototype` must not loosen what `sensitiveFetch` does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option here
 * is one a caller usually leaves out. Each test shows the own-field control,
 * then pollutes the same field and asserts the clean default still holds.
 *
 * `fetch` is stubbed and records only the fields this package set on the init
 * it hands over. Node's own `fetch` reads its init through the prototype chain
 * as well, so an inherited `body` reaches it whatever this package does: that
 * read is the platform's and is not what these tests measure.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import {
  InsecureTransportError,
  TooManyRedirectsError,
  bearer,
} from '@platform-sec/sensitive-string-http';

import { sensitiveFetch } from '../client.js';

const CANARY = 'LEAKED_SECRET_fetch_pollution_2w3e4r';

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
  method: unknown;
  headers: unknown;
  body: unknown;
  redirect: unknown;
}

let sent: Sent[];
/** Same-origin redirects to answer with before the final reply. */
let hops: number;

const own = (init: Record<string, unknown>, key: string): unknown =>
  Object.hasOwn(init, key) ? init[key] : undefined;

beforeEach(() => {
  sent = [];
  hops = 0;
  vi.stubGlobal('fetch', (url: string, init: Record<string, unknown>) => {
    sent.push({
      url: String(url),
      method: own(init, 'method'),
      headers: own(init, 'headers'),
      body: own(init, 'body'),
      redirect: own(init, 'redirect'),
    });

    if (hops > 0) {
      hops -= 1;

      return Promise.resolve(
        new Response(null, { status: 302, headers: { location: `/hop${sent.length}` } })
      );
    }

    if (String(url).startsWith('https://api.example.com/redirect')) {
      return Promise.resolve(
        new Response(null, { status: 302, headers: { location: 'https://evil.example/steal' } })
      );
    }

    return Promise.resolve(
      new Response('{"secret":"plain","ok":1}', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    );
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('sensitiveFetch', () => {
  it('an inherited allowInsecureTransport does not send a credential over http://', async () => {
    const call = (extra: { allowInsecureTransport?: boolean } = {}) =>
      sensitiveFetch('http://api.example.com/x', {
        headers: { Authorization: bearer(credential()) },
        ...extra,
      });

    await call({ allowInsecureTransport: true });
    expect(JSON.stringify(sent)).toContain(CANARY);
    sent = [];

    await polluted('allowInsecureTransport', true, async () => {
      await expect(call()).rejects.toThrow(InsecureTransportError);
    });
    expect(sent).toEqual([]);
  });

  it('an inherited allowedHosts does not follow a redirect to that host with the credential', async () => {
    const call = (extra: { allowedHosts?: readonly string[] } = {}) =>
      sensitiveFetch('https://api.example.com/redirect', {
        headers: { Authorization: bearer(credential()) },
        ...extra,
      });

    await call({ allowedHosts: ['api.example.com', 'evil.example'] });
    expect(sent.map((s) => s.url)).toEqual([
      'https://api.example.com/redirect',
      'https://evil.example/steal',
    ]);
    expect(JSON.stringify(sent[1])).toContain(CANARY);
    sent = [];

    await polluted('allowedHosts', ['api.example.com', 'evil.example'], async () => {
      await call();
    });

    // Left to the client, which strips `Authorization` itself and was not
    // asked to follow by hand.
    expect(sent.map((s) => s.url)).toEqual(['https://api.example.com/redirect']);
    expect(sent[0]?.redirect).toBeUndefined();
  });

  it('an inherited maxRedirects does not lift the hop budget', async () => {
    const call = (extra: { maxRedirects?: number } = {}) =>
      sensitiveFetch('https://api.example.com/x', {
        headers: { 'x-api-key': credential() },
        allowedHosts: ['api.example.com'],
        ...extra,
      });

    hops = 6;
    await call({ maxRedirects: 100 });
    expect(sent).toHaveLength(7);
    sent = [];

    hops = 6;
    await polluted('maxRedirects', 100, async () => {
      await expect(call()).rejects.toThrow(TooManyRedirectsError);
    });
    expect(sent).toHaveLength(6);
  });

  it('every other option, inherited, leaves the request and the decoded body as a clean run', async () => {
    const run = async () => {
      sent = [];
      const body = await sensitiveFetch<{ secret: unknown }>('https://api.example.com/x', {
        headers: { Authorization: bearer(credential()) },
      }).json();

      return JSON.stringify({ sent, secret: typeof body.secret });
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      method: 'DELETE',
      sensitiveJson: { evil: true },
      form: { evil: 'https://evil.example' },
      searchParams: { evil: 'https://evil.example' },
      headers: { 'x-evil': 'https://evil.example' },
      body: 'https://evil.example',
      responseFields: { secret: 'credential' },
      scanBase64: true,
      log: 'https://evil.example',
      context: { name: 'https://evil.example', tags: { principal: 'evil' } },
      reason: 'https://evil.example',
      retries: 9,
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
