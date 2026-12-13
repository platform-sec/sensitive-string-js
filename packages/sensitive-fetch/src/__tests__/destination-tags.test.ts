import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';
import { apiKey } from '@platform-sec/sensitive-string-http';
import { startRecordingServer } from '@platform-sec/sensitive-string-http/testing';
import type { RecordingServer } from '@platform-sec/sensitive-string-http/testing';

import { sensitiveFetch } from '../client.js';

/**
 * Core's destination binding, hop by hop.
 *
 * Whenever a policy applies the wrapper follows redirects itself with
 * `redirect: 'manual'` and rebuilds every hop through `prepareRequest`, so a
 * value bound with `destinations` reveals again under the host the server
 * named, and is refused before anything is sent there.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';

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

    const { error, reveals } = await audited(() =>
      sensitiveFetch(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: [second.host],
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect((error as DestinationRestrictedError).currentValue).toBe(second.host);
    expect(second.requests).toHaveLength(0);
    expect(reveals.map((tags) => [tags['host'], tags['hop']])).toEqual([[origin.host, 1]]);
  });

  it('with a body a 307 re-sends is refused the same way', async () => {
    origin.reply({ status: 307, headers: { location: `${second.origin}/landing` } });

    const { error } = await audited(() =>
      sensitiveFetch(`${origin.origin}/redirect`, {
        method: 'POST',
        allowInsecureTransport: true,
        allowedHosts: [second.host],
        sensitiveJson: { secret: boundTo(origin.host) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(second.requests).toHaveLength(0);
  });

  it('inside one origin reveals again under the same host and is followed', async () => {
    origin.replyOnce({ status: 302, headers: { location: `${origin.origin}/landing` } });

    const { error, reveals } = await audited(() =>
      sensitiveFetch(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: [origin.host],
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[1]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => [tags['host'], tags['hop']])).toEqual([
      [origin.host, 1],
      [origin.host, 2],
    ]);
  });

  it("under 'strip' reveals nothing for the second host, so nothing bound is refused or sent", async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error, reveals } = await audited(() =>
      sensitiveFetch(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: 'strip',
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
        searchParams: { token: boundTo(origin.host) },
      })
    );

    expect(error).toBeUndefined();
    expect(second.requests).toHaveLength(1);
    expect(second.transcript).not.toContain(CANARY);
    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host, origin.host]);
  });
});

describe('the host tag', () => {
  it('is URL.host of the request, so an uppercase host matches a lowercase binding', async () => {
    const port = origin.host.split(':')[1] ?? '';

    const { error, reveals } = await audited(() =>
      sensitiveFetch(`http://LOCALHOST:${port}/x`, {
        allowInsecureTransport: true,
        headers: { 'x-api-key': apiKey(boundTo(`localhost:${port}`)) },
      })
    );

    expect(error).toBeUndefined();
    expect(origin.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(reveals.map((tags) => tags['host'])).toEqual([`localhost:${port}`]);
  });

  it('leaves userinfo out, and a binding cannot name it', async () => {
    // fetch refuses a URL with credentials after the reveal, so the tag is read
    // from the audit record rather than from a request that arrived.
    const { reveals } = await audited(() =>
      sensitiveFetch(`http://user:pass@${origin.host}/x`, {
        allowInsecureTransport: true,
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(reveals.map((tags) => tags['host'])).toEqual([origin.host]);
    expect(() => boundTo(`user@${origin.host}`)).toThrow(RangeError);
  });

  it('is the punycode form of an IDN host, and the Unicode spelling is refused at construction', async () => {
    // Nothing listens there: the request fails after the reveal, which is
    // enough to read the tag the binding was checked against.
    const { reveals } = await audited(() =>
      sensitiveFetch('http://bücher.invalid/x', {
        allowInsecureTransport: true,
        headers: { 'x-api-key': apiKey(boundTo('xn--bcher-kva.invalid')) },
      })
    );

    expect(reveals.map((tags) => tags['host'])).toEqual(['xn--bcher-kva.invalid']);
    expect(() => boundTo('bücher.invalid')).toThrow(RangeError);
  });
});
