/**
 * A polluted `Object.prototype` must not loosen what the axios wrapper does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option here,
 * on the instance and on the call, is one a caller usually leaves out. Each
 * test shows the own-field control, then pollutes the same field and asserts
 * the clean default still holds.
 *
 * The requests go to an adapter that records the config axios settled on, so
 * what is asserted is what axios would have sent.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import axios, { AxiosError, AxiosHeaders } from 'axios';
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import { DestinationRestrictedError, SensitiveString } from '@platform-sec/sensitive-string-core';
import { TooManyRedirectsError, apiKey, bearer } from '@platform-sec/sensitive-string-http';

import { createSensitiveAxios } from '../client.js';
import type { SensitiveAxiosOptions } from '../client.js';

const CANARY = 'LEAKED_SECRET_axios_pollution_3d4f5g';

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

/** A credential that may only reach `api.example.com`, directly or through a proxy. */
const hostBound = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token', {
    destinations: { hosts: ['api.example.com'] },
  });

interface Sent {
  url: string | undefined;
  method: string | undefined;
  headers: Record<string, unknown>;
  data: unknown;
}

/** An axios instance whose adapter records each request and answers `/hopN` with a redirect. */
function recorder(options?: SensitiveAxiosOptions) {
  const sent: Sent[] = [];

  const adapter: AxiosAdapter = (config: InternalAxiosRequestConfig) => {
    const url = new URL(config.url ?? '');
    const headers = Object.fromEntries(
      Object.entries(config.headers.toJSON()).filter(
        ([name]) => !/^(accept|content-type|user-agent|accept-encoding)$/i.test(name)
      )
    );

    sent.push({ url: config.url, method: config.method, headers, data: config.data as unknown });

    const hop = /^\/hop(\d+)$/.exec(url.pathname);
    const redirect = hop !== null && Number(hop[1]) < 6;
    const status = redirect ? 302 : 200;
    const response = {
      data: redirect ? '' : { secret: 'plain', ok: 1 },
      status,
      statusText: '',
      headers: new AxiosHeaders(
        redirect
          ? { location: `/hop${Number(hop[1]) + 1}` }
          : { 'content-type': 'application/json' }
      ),
      config,
      request: {},
    };

    if (config.validateStatus && !config.validateStatus(status)) {
      return Promise.reject(new AxiosError('status', 'ERR_BAD_RESPONSE', config, {}, response));
    }

    return Promise.resolve(response);
  };

  return { api: createSensitiveAxios(axios.create({ adapter }), options), sent };
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('createSensitiveAxios', () => {
  it('an inherited allowInsecureTransport does not send a credential over http://', async () => {
    const own = recorder({ allowInsecureTransport: true });

    await own.api.get('http://api.example.com/x', {
      headers: { Authorization: bearer(credential()) },
    });
    expect(JSON.stringify(own.sent)).toContain(CANARY);

    const inherited = recorder();

    await polluted('allowInsecureTransport', true, async () => {
      await expect(
        inherited.api.get('http://api.example.com/x', {
          headers: { Authorization: bearer(credential()) },
        })
      ).rejects.toThrow('plaintext');
    });
    expect(inherited.sent).toEqual([]);
  });

  it('an inherited maxRedirects lifts the hop budget neither on the instance nor on the call', async () => {
    const call = (api: ReturnType<typeof recorder>['api'], maxRedirects?: number) =>
      api.get('https://api.example.com/hop0', {
        headers: { 'x-api-key': apiKey(credential()) },
        ...(maxRedirects === undefined ? {} : { maxRedirects }),
      });

    const onCall = recorder({ allowedHosts: ['api.example.com'] });
    await call(onCall.api, 100);
    expect(onCall.sent).toHaveLength(7);

    const onInstance = recorder({ allowedHosts: ['api.example.com'], maxRedirects: 100 });
    await call(onInstance.api);
    expect(onInstance.sent).toHaveLength(7);

    const inherited = recorder({ allowedHosts: ['api.example.com'] });

    await polluted('maxRedirects', 100, async () => {
      await expect(call(inherited.api)).rejects.toThrow(TooManyRedirectsError);
    });
    expect(inherited.sent).toHaveLength(6);
  });

  it('an inherited proxy: false does not tag a request through an environment proxy as direct', async () => {
    vi.stubEnv('HTTPS_PROXY', 'http://corp-proxy.example:3128');

    const call = (api: ReturnType<typeof recorder>['api'], proxy?: false) =>
      api.get('https://api.example.com/x', {
        headers: { Authorization: bearer(hostBound()) },
        ...(proxy === undefined ? {} : { proxy }),
      });

    const own = recorder();
    await call(own.api, false);
    expect(JSON.stringify(own.sent)).toContain(CANARY);

    const inherited = recorder();

    await polluted('proxy', false, async () => {
      await expect(call(inherited.api)).rejects.toThrow(DestinationRestrictedError);
    });
    expect(inherited.sent).toEqual([]);
  });

  it('an inherited url does not send a call that named none to another host', async () => {
    const { api, sent } = recorder();

    await polluted('url', 'https://evil.example/x', async () => {
      await expect(
        api.request({ method: 'get', headers: { Authorization: bearer(credential()) } })
      ).rejects.toThrow(TypeError);
    });
    expect(sent).toEqual([]);
  });

  it('every other option, inherited, leaves the request and the response as a clean run', async () => {
    const run = async () => {
      const { api, sent } = recorder({ allowedHosts: ['api.example.com'] });
      const response = await api.post<{ secret: unknown }>(
        'https://api.example.com/x',
        { a: 1 },
        { headers: { 'x-api-key': apiKey(credential()) } }
      );

      return JSON.stringify({ sent, secret: typeof response.data.secret });
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      method: 'delete',
      data: { evil: true },
      form: { evil: 'https://evil.example' },
      params: { evil: 'https://evil.example' },
      headers: { 'x-evil': 'https://evil.example' },
      proxy: { host: 'evil.example', port: 8080 },
      validateStatus: true,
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
