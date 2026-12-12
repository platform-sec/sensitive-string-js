/**
 * A polluted `Object.prototype` must not loosen what the got wrapper does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option here,
 * on the instance and on the call, is one a caller usually leaves out. Each
 * test shows the own-field control, then pollutes the same field and asserts
 * the clean default still holds. The requests go to loopback recording
 * servers, so what is asserted is what reached a socket.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { RedirectHostNotAllowedError, apiKey } from '@platform-sec/sensitive-string-http';
import { SensitiveString } from '@platform-sec/sensitive-string-core';

import { createSensitiveGot } from '../client.js';
import type { SensitiveGotOptions } from '../client.js';
import { instance, startRecordingServer } from './fixtures.js';
import type { RecordingServer } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_got_pollution_5g6h7j';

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

let origin: RecordingServer;
let second: RecordingServer;

beforeEach(async () => {
  origin = await startRecordingServer();
  second = await startRecordingServer();
});

afterEach(async () => {
  await Promise.all([origin.close(), second.close()]);
});

const api = (options?: SensitiveGotOptions) => createSensitiveGot(instance(origin), options);

describe('createSensitiveGot', () => {
  it('an inherited allowedHosts does not let a redirect carry the credential to that host', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    await api({ allowedHosts: [second.host] }).get('start', {
      headers: { 'x-api-key': apiKey(credential()) },
    });
    expect(second.transcript).toContain(CANARY);
    second.reset();

    await polluted('allowedHosts', [second.host], async () => {
      await expect(
        api().get('start', { headers: { 'x-api-key': apiKey(credential()) } })
      ).rejects.toThrow(RedirectHostNotAllowedError);
    });
    expect(second.requests).toEqual([]);
  });

  it('an inherited retries does not reveal the credential once per extra attempt', async () => {
    origin.reply({ status: 500, body: '' });

    await expect(
      api({ retries: 3 }).get('x', { headers: { 'x-api-key': apiKey(credential()) } })
    ).rejects.toThrow();
    expect(origin.requests).toHaveLength(4);
    origin.reset();

    await polluted('retries', 3, async () => {
      await expect(
        api().get('x', { headers: { 'x-api-key': apiKey(credential()) } })
      ).rejects.toThrow();
    });
    expect(origin.requests).toHaveLength(1);
  });

  it('every other option, inherited, leaves the request and the response as a clean run', async () => {
    origin.reply({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"secret":"plain"}',
    });

    const run = async () => {
      origin.reset();
      const response = await api({ allowedHosts: [origin.host] }).post<unknown>(
        'x',
        { a: 1 },
        { headers: { 'x-api-key': apiKey(credential()) } }
      );

      return JSON.stringify({
        requests: origin.requests.map(({ method, target, body, headers }) => ({
          method,
          target,
          body,
          headers: Object.keys(headers).sort(),
          key: headers['x-api-key'],
        })),
        body: response.body,
      });
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      method: 'DELETE',
      json: { evil: true },
      form: { evil: 'https://evil.example' },
      searchParams: { evil: 'https://evil.example' },
      headers: { 'x-evil': 'https://evil.example' },
      hooks: { afterResponse: 'https://evil.example' },
      responseFields: { secret: 'credential' },
      retries: 3,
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
    expect(clean).not.toContain('evil');
  });
});
