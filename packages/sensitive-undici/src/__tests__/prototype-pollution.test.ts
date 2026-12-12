/**
 * A polluted `Object.prototype` must not loosen what this package does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option here
 * is one a caller usually leaves out. Each test shows the own-field control,
 * then pollutes the same field and asserts the clean default still holds.
 *
 * The requests go to a `MockAgent`, passed as the caller's own `dispatcher`.
 * undici reads the options it is handed through the prototype chain itself,
 * so an inherited `body` or `query` reaches it whatever this package does;
 * that read is undici's, and those two names are left out of the run below.
 */
import { describe, expect, it, vi } from 'vitest';
import { MockAgent } from 'undici';
import type { Dispatcher } from 'undici';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import {
  InsecureTransportError,
  MarkerLeakError,
  TooManyRedirectsError,
  bearer,
} from '@platform-sec/sensitive-string-http';

import { sensitiveRequest } from '../client.js';
import { markerGuard } from '../interceptor.js';

const CANARY = 'LEAKED_SECRET_undici_pollution_8i9o0p';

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
  origin: string;
  path: string;
  method: string;
  headers: unknown;
  body: unknown;
}

/** A dispatcher answering every origin the tests name, recording what it was sent. */
function mockServer(): { dispatcher: MockAgent; sent: Sent[] } {
  const dispatcher = new MockAgent();
  const sent: Sent[] = [];

  dispatcher.disableNetConnect();

  for (const origin of ['http://api.example.com', 'https://api.example.com']) {
    dispatcher
      .get(origin)
      // Every matcher named, since the mock reads an absent one through the
      // prototype chain too.
      .intercept({ path: () => true, method: () => true, headers: () => true, body: () => true })
      .reply((opts) => {
        sent.push({
          origin,
          path: opts.path,
          method: opts.method,
          headers: opts.headers,
          body: opts.body,
        });

        const hop = /^\/hop(\d+)$/.exec(opts.path);

        if (hop !== null && Number(hop[1]) < 6) {
          return {
            statusCode: 302,
            data: '',
            responseOptions: { headers: { location: `/hop${Number(hop[1]) + 1}` } },
          };
        }

        return {
          statusCode: 200,
          data: '{"secret":"plain","ok":1}',
          responseOptions: { headers: { 'content-type': 'application/json' } },
        };
      })
      .persist();
  }

  return { dispatcher, sent };
}

describe('sensitiveRequest', () => {
  it('an inherited allowInsecureTransport does not send a credential over http://', async () => {
    const { dispatcher, sent } = mockServer();
    const call = (extra: { allowInsecureTransport?: boolean } = {}) =>
      sensitiveRequest('http://api.example.com/x', {
        dispatcher,
        headers: { authorization: bearer(credential()) },
        ...extra,
      });

    await call({ allowInsecureTransport: true });
    expect(JSON.stringify(sent)).toContain(CANARY);
    sent.length = 0;

    await polluted('allowInsecureTransport', true, async () => {
      await expect(call()).rejects.toThrow(InsecureTransportError);
    });
    expect(sent).toEqual([]);
  });

  it('an inherited maxRedirects does not lift the hop budget', async () => {
    const { dispatcher, sent } = mockServer();
    const call = (extra: { maxRedirects?: number } = {}) =>
      sensitiveRequest('https://api.example.com/hop0', {
        dispatcher,
        headers: { 'x-api-key': credential() },
        allowedHosts: ['api.example.com'],
        ...extra,
      });

    await call({ maxRedirects: 100 });
    expect(sent).toHaveLength(7);
    sent.length = 0;

    await polluted('maxRedirects', 100, async () => {
      await expect(call()).rejects.toThrow(TooManyRedirectsError);
    });
    expect(sent).toHaveLength(6);
  });

  it('every other option, inherited, leaves the request and the decoded body as a clean run', async () => {
    const run = async () => {
      const { dispatcher, sent } = mockServer();
      const response = await sensitiveRequest<{ secret: unknown }>('https://api.example.com/x', {
        dispatcher,
        headers: { authorization: bearer(credential()) },
      });
      const body = await response.json();

      return JSON.stringify({ sent, secret: typeof body.secret });
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      method: 'DELETE',
      json: { evil: true },
      form: { evil: 'https://evil.example' },
      headers: { 'x-evil': 'https://evil.example' },
      responseFields: { secret: 'credential' },
      allowedHosts: ['evil.example'],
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

describe('markerGuard', () => {
  it('an inherited base64 does not change the scan every dispatch gets', async () => {
    const send = (options?: { base64?: boolean }) => {
      const dispatch = vi.fn(() => true) as unknown as Dispatcher['dispatch'];

      return markerGuard(options)(dispatch)(
        { path: '/x', method: 'GET', headers: { 'x-trace': 'W1JFREFDVEVE' } },
        {}
      );
    };

    expect(() => send({ base64: true })).toThrow(MarkerLeakError);
    expect(send()).toBe(true);

    await polluted('base64', true, () => {
      expect(send()).toBe(true);
      expect(send({})).toBe(true);
    });
  });
});
