import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios from 'axios';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';
import { apiKey } from '@platform-sec/sensitive-string-http';

import { createSensitiveAxios } from '../client.js';
import { CANARY, startRecordingServer } from './fixtures.js';
import type { RecordingServer } from './fixtures.js';

/**
 * The tags core's destination binding reads, against where axios really sends.
 *
 * `tags.host` and `tags.proxy` have to describe the machines that receive the
 * bytes. Two places they did not: a proxy set on the instance rather than the
 * call, which axios routes through and the wrapper tagged as direct, and an
 * instance with `allowAbsoluteUrls: false`, which axios joins every URL onto
 * the base of while the wrapper tagged the absolute URL's host.
 */

let origin: RecordingServer;
let second: RecordingServer;
let proxy: RecordingServer;

beforeEach(async () => {
  origin = await startRecordingServer();
  second = await startRecordingServer();
  proxy = await startRecordingServer();
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await Promise.all([origin.close(), second.close(), proxy.close()]);
});

function boundTo(...hosts: string[]): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_token', { destinations: { hosts } });
}

function proxyConfig(server: RecordingServer) {
  return { protocol: 'http', host: '127.0.0.1', port: Number(server.host.split(':')[1]) };
}

async function audited(call: () => Promise<unknown>): Promise<{
  error: unknown;
  reveals: Record<string, unknown>[];
}> {
  const reveals: Record<string, unknown>[] = [];
  let error: unknown;

  await withRevealContext(
    {
      name: 'destination-tags',
      auditReveal: (_value, _details, context: RevealContext) => {
        reveals.push({ ...context.tags });
      },
    },
    async () => {
      try {
        await call();
      } catch (caught) {
        error = caught;
      }
    }
  );

  return { error, reveals };
}

describe('a proxy set on the instance', () => {
  it('is tagged, so a value bound to the host alone refuses it before anything is sent', async () => {
    const api = createSensitiveAxios(axios.create({ proxy: proxyConfig(proxy) }), {
      allowInsecureTransport: true,
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect((error as DestinationRestrictedError).restriction).toBe('proxy');
    expect((error as DestinationRestrictedError).currentValue).toBe(proxy.host);
    expect(reveals).toEqual([]);
    expect(proxy.requests).toHaveLength(0);
    expect(origin.requests).toHaveLength(0);
  });

  it('is allowed when the binding names it, and the reveal is tagged with it', async () => {
    const api = createSensitiveAxios(axios.create({ proxy: proxyConfig(proxy) }), {
      allowInsecureTransport: true,
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/x`, {
        headers: { 'x-api-key': apiKey(boundTo(origin.host, proxy.host)) },
      })
    );

    expect(error).toBeUndefined();
    // The request went where the tag says: to the proxy, naming the origin.
    expect(proxy.requests[0]?.target).toBe(`${origin.origin}/x`);
    expect(proxy.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => [tags['host'], tags['proxy']])).toEqual([
      [origin.host, proxy.host],
    ]);
  });

  it("gives way to the call's own proxy: false, as axios's merge does", async () => {
    const api = createSensitiveAxios(axios.create({ proxy: proxyConfig(proxy) }), {
      allowInsecureTransport: true,
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/x`, {
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
        proxy: false,
      })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(proxy.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['proxy'])).toEqual([undefined]);
  });

  it('proxy: false on the instance is read as direct, not as the environment proxy', async () => {
    vi.stubEnv('HTTP_PROXY', proxy.origin);

    const api = createSensitiveAxios(axios.create({ proxy: false }), {
      allowInsecureTransport: true,
    });

    const { error } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(proxy.requests).toHaveLength(0);
  });

  it('an environment proxy is tagged and refused for a host-bound value', async () => {
    vi.stubEnv('HTTP_PROXY', proxy.origin);

    const api = createSensitiveAxios(axios.create(), { allowInsecureTransport: true });

    const { error } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(proxy.transcript).not.toContain(CANARY);
    expect(origin.requests).toHaveLength(0);
  });
});

describe('allowAbsoluteUrls: false', () => {
  it('tags the base host axios sends to, not the host of an absolute URL', async () => {
    const api = createSensitiveAxios(
      axios.create({ baseURL: second.origin, allowAbsoluteUrls: false }),
      { allowInsecureTransport: true }
    );

    const { error } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    // Bound to the absolute URL's host, and axios would have sent it to the
    // base's: refused, and neither server received anything.
    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect((error as DestinationRestrictedError).currentValue).toBe(second.host);
    expect(origin.requests).toHaveLength(0);
    expect(second.requests).toHaveLength(0);
  });

  it('sends a relative URL to the base once, under the base host', async () => {
    const api = createSensitiveAxios(
      axios.create({ baseURL: second.origin, allowAbsoluteUrls: false }),
      { allowInsecureTransport: true }
    );

    const { error, reveals } = await audited(() =>
      api.get('/x', { headers: { 'x-api-key': apiKey(boundTo(second.host)) } })
    );

    expect(error).toBeUndefined();
    expect(second.requests[0]?.target).toBe('/x');
    expect(second.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => tags['host'])).toEqual([second.host]);
  });

  it('is read from the call when the call states it, as axios reads it', async () => {
    const api = createSensitiveAxios(axios.create({ baseURL: second.origin }), {
      allowInsecureTransport: true,
    });

    const { error } = await audited(() =>
      api.get(`${origin.origin}/x`, {
        allowAbsoluteUrls: false,
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(origin.requests).toHaveLength(0);
    expect(second.requests).toHaveLength(0);
  });

  it('an absolute URL is still sent to its own host when the flag is left alone', async () => {
    const api = createSensitiveAxios(axios.create({ baseURL: second.origin }), {
      allowInsecureTransport: true,
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });
});

describe('a redirect hop', () => {
  it('reveals again under the second host and is refused for a value bound to the first', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveAxios(axios.create(), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/redirect`, {
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });
});
