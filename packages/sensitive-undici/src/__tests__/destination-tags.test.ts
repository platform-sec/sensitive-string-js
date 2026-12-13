import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { Agent, interceptors } from 'undici';
import type { Dispatcher } from 'undici';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';
import { RedirectHostNotAllowedError, apiKey } from '@platform-sec/sensitive-string-http';
import { startRecordingServer } from '@platform-sec/sensitive-string-http/testing';
import type { RecordingServer } from '@platform-sec/sensitive-string-http/testing';

import { sensitiveRequest } from '../client.js';

/**
 * Core's destination binding, hop by hop.
 *
 * The wrapper follows redirects itself whenever a policy applies, and every
 * hop it follows goes back through `prepareRequest`, so a value bound with
 * `destinations` reveals again under the host the server named. That holds
 * only while undici follows nothing on its own: a dispatcher composed with
 * `interceptors.redirect` followed the hop inside the one call, with the
 * strings revealed for the first host.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';

let origin: RecordingServer;
let second: RecordingServer;
let following: Dispatcher;

beforeEach(async () => {
  origin = await startRecordingServer();
  second = await startRecordingServer();
  following = new Agent().compose(interceptors.redirect({ maxRedirections: 3 }));
});

afterEach(async () => {
  await Promise.all([origin.close(), second.close(), following.close()]);
});

function boundTo(...hosts: string[]): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_token', { destinations: { hosts } });
}

async function audited(call: () => Promise<unknown>): Promise<{
  error: unknown;
  hosts: unknown[];
}> {
  const hosts: unknown[] = [];
  let error: unknown;

  await withRevealContext(
    {
      name: 'destination-tags',
      auditReveal: (_value, _details, context: RevealContext) => {
        hosts.push(context.tags?.['host']);
      },
    },
    async () => {
      try {
        const response = (await call()) as { body: { dump(): Promise<void> } };
        await response.body.dump();
      } catch (caught) {
        error = caught;
      }
    }
  );

  return { error, hosts };
}

describe('a redirect hop reveals again under its own host', () => {
  it('refuses a hop to a host in allowedHosts that the binding does not name', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error, hosts } = await audited(() =>
      sensitiveRequest(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: [second.host],
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect((error as DestinationRestrictedError).currentValue).toBe(second.host);
    expect(second.requests).toHaveLength(0);
    expect(hosts).toEqual([origin.host]);
  });

  it('follows a hop the binding allows, revealing under the second host', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error, hosts } = await audited(() =>
      sensitiveRequest(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: [second.host],
        headers: { 'x-api-key': apiKey(boundTo(origin.host, second.host)) },
      })
    );

    expect(error).toBeUndefined();
    expect(second.requests[0]?.headers['x-api-key']).toBe(CANARY);
    expect(hosts).toEqual([origin.host, second.host]);
  });
});

describe('a dispatcher that follows redirects itself', () => {
  it('does not follow a hop the default policy refuses', async () => {
    // Before the wrapper turned the interceptor off for its own call, the
    // dispatcher followed the 302 and sent x-api-key to the second host,
    // under a policy that refuses every hop.
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error } = await audited(() =>
      sensitiveRequest(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        dispatcher: following,
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(RedirectHostNotAllowedError);
    expect(second.requests).toHaveLength(0);
    expect(second.transcript).not.toContain(CANARY);
  });

  it('checks the binding on a hop to a host in allowedHosts', async () => {
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error, hosts } = await audited(() =>
      sensitiveRequest(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        allowedHosts: [second.host],
        dispatcher: following,
        headers: { 'x-api-key': apiKey(boundTo(origin.host)) },
      })
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(second.requests).toHaveLength(0);
    expect(hosts).toEqual([origin.host]);
  });

  it('still lets the dispatcher follow when no policy applies', async () => {
    // Nothing in a header this client keeps across origins, so the wrapper
    // leaves redirects to the dispatcher, as it did before.
    origin.reply({ status: 302, headers: { location: `${second.origin}/landing` } });

    const { error } = await audited(() =>
      sensitiveRequest(`${origin.origin}/redirect`, {
        allowInsecureTransport: true,
        dispatcher: following,
      })
    );

    expect(error).toBeUndefined();
    expect(second.requests).toHaveLength(1);
  });
});
