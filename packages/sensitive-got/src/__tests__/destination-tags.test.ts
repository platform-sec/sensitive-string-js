import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';
import {
  apiKey,
  bearer,
  RedirectWouldResendCredentialError,
} from '@platform-sec/sensitive-string-http';

import { createSensitiveGot } from '../client.js';
import { CANARY, instance, startRecordingServer } from './fixtures.js';
import type { RecordingServer } from './fixtures.js';

/**
 * Core's destination binding, through got's own redirect handling.
 *
 * The other four wrappers rebuild every hop through `prepareRequest`, so a hop
 * reveals again under the host the server named. got follows hops itself, and
 * before the wrapper revealed per hop it re-sent the strings revealed for the
 * first host: a value bound to the first host reached a host in `allowedHosts`
 * in a custom header, and any host at all in a 307's body. These pin that the
 * hop now reveals under its own `tags.host` and is refused before got sends.
 */

let origin: RecordingServer;
let second: RecordingServer;

beforeEach(async () => {
  origin = await startRecordingServer();
  second = await startRecordingServer();
});

afterEach(async () => {
  await Promise.all([origin.close(), second.close()]);
});

function boundTo(...hosts: string[]): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_token', { destinations: { hosts } });
}

/** Run a call and collect the tags of every reveal it performs. */
async function audited<T>(
  call: () => Promise<T>
): Promise<{ result: T | undefined; error: unknown; reveals: Record<string, unknown>[] }> {
  const reveals: Record<string, unknown>[] = [];
  let result: T | undefined;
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
        result = await call();
      } catch (caught) {
        error = caught;
      }
    }
  );

  return { result, error, reveals };
}

describe('a redirect hop reveals again under its own host', () => {
  it('refuses a hop to a host in allowedHosts that the binding does not name', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error, reveals } = await audited(() =>
      api.get('/redirect', { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect((error as DestinationRestrictedError).restriction).toBe('host');
    expect((error as DestinationRestrictedError).currentValue).toBe(second.host);
    expect(second.requests).toHaveLength(0);
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });

  it('refuses a 307 that would re-send a wrapped body to another host, with no policy configured', async () => {
    // No custom header, so before the body counted toward the policy this was
    // got's own redirect handling, which keeps the body across a 307 and sent
    // it to the second host without any check of where it was going.
    origin.reply({ status: 307, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), { allowInsecureTransport: true });

    const { error, reveals } = await audited(() =>
      api.post('/redirect', { secret: boundTo(origin.host) })
    );

    expect(error).toBeInstanceOf(RedirectWouldResendCredentialError);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });

  it('reveals a body again under a host the caller named, and refuses a value bound elsewhere', async () => {
    origin.reply({ status: 307, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error } = await audited(() => api.post('/redirect', { secret: boundTo(origin.host) }));

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(second.requests).toHaveLength(0);
  });

  it('follows a hop the binding allows, and audits it under the hop and its host', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error, reveals } = await audited(() =>
      api.get('/redirect', {
        headers: { 'x-api-key': apiKey(boundTo(origin.host, second.host)) },
      })
    );

    expect(error).toBeUndefined();
    expect(second.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => [tags['host'], tags['hop']])).toEqual([
      [origin.host, 1],
      [second.host, 2],
    ]);
  });

  it('does not reveal a header got strips at the boundary, so a bound Authorization is not refused', async () => {
    // got removes Authorization on a cross-origin hop before the hook runs.
    // The hop sends nothing bound, so it reveals nothing and is not refused.
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error, reveals } = await audited(() =>
      api.get('/redirect', { headers: { authorization: bearer(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(second.requests).toHaveLength(1);
    expect(second.transcript).not.toContain(CANARY);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });

  it('keeps a bound value on a same-origin hop', async () => {
    origin.replyOnce({ status: 302, headers: { location: `${origin.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [origin.host],
    });

    const { error, reveals } = await audited(() =>
      api.get('/redirect', { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[1]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => [tags['host'], tags['hop']])).toEqual([
      [origin.host, 1],
      [origin.host, 2],
    ]);
  });

  it('does not retry a hop the gate refused', async () => {
    // A retry would reveal toward the first host again and be refused at the
    // same hop again.
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
      retries: 2,
    });

    const { error } = await audited(() =>
      api.get('/redirect', { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(origin.requests).toHaveLength(1);
    expect(second.requests).toHaveLength(0);
  });

  it("runs the caller's own beforeRedirect when no policy is configured", async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveGot(instance(origin), { allowInsecureTransport: true });
    const seen: string[] = [];

    await api.get('/redirect', {
      headers: { authorization: bearer(boundTo(origin.host)) },
      hooks: {
        beforeRedirect: [
          (options) => {
            seen.push(String(options.url));
          },
        ],
      },
    });

    expect(seen).toEqual([`${second.origin}/landing`]);
    expect(second.transcript).not.toContain(CANARY);
  });
});

describe('a retry', () => {
  it('reveals once per attempt under the same host', async () => {
    origin.replyOnce({ status: 503 });

    const api = createSensitiveGot(instance(origin), { allowInsecureTransport: true, retries: 1 });

    const { error, reveals } = await audited(() =>
      api.get('/flaky', { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests).toHaveLength(2);
    expect(reveals.map((tags) => [tags['host'], tags['attempt']])).toEqual([
      [origin.host, 1],
      [origin.host, 2],
    ]);
  });
});
