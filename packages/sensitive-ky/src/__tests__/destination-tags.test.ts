import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import ky from 'ky';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';
import { apiKey } from '@platform-sec/sensitive-string-http';

import { createSensitiveKy } from '../client.js';
import { CANARY, instance, startRecordingServer } from './fixtures.js';
import type { RecordingServer } from './fixtures.js';

/**
 * Core's destination binding through ky: every hop and every attempt is
 * prepared again, so each reveal is tagged with the host it is sent to.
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

describe('a redirect hop', () => {
  it('to a host in allowedHosts the binding does not name is refused before it is sent', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveKy(instance(), {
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

  it('allowed by the binding reveals again under the second host', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const api = createSensitiveKy(instance(), {
      allowInsecureTransport: true,
      allowedHosts: [second.host],
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/redirect`, {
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
});

describe('a retry', () => {
  it('reveals once per attempt, under the same host', async () => {
    origin.replyOnce({ status: 503 });

    const api = createSensitiveKy(instance(), { allowInsecureTransport: true, retries: 1 });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/flaky`, {
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeUndefined();
    expect(origin.requests).toHaveLength(2);
    expect(reveals.map((tags) => [tags['host'], tags['attempt']])).toEqual([
      [origin.host, 1],
      [origin.host, 2],
    ]);
  });
});

describe('a prefix', () => {
  it("is the wrapper's, not one set on the ky instance, and the reveal names the host ky sends to", async () => {
    // ky's own prefix is neutralized for the call, so a relative URL goes to
    // the wrapper's prefix and the tag says so.
    const api = createSensitiveKy(ky.create({ retry: 0, prefix: second.origin }), {
      allowInsecureTransport: true,
      prefix: origin.origin,
    });

    const { error, reveals } = await audited(() =>
      api.get('x', { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });

  it('does not apply to an absolute URL, which is sent to and tagged with its own host', async () => {
    const api = createSensitiveKy(instance(), {
      allowInsecureTransport: true,
      prefix: second.origin,
    });

    const { error, reveals } = await audited(() =>
      api.get(`${origin.origin}/x`, { headers: { 'x-api-key': apiKey(boundTo(origin.host)) } })
    );

    expect(error).toBeUndefined();
    expect(origin.requests).toHaveLength(1);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
  });
});
