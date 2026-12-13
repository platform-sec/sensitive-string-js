import { describe, expect, it, vi } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';

import { InfisicalSecretSource } from '../source.js';
import type { InfisicalTransport } from '../transport.js';

/**
 * The tags core's destination binding reads, on the token reveal.
 *
 * With this package's own transport the token goes to the endpoint's host
 * over HTTP, and the reveal says so: a token built with `destinations` reaches
 * that host and no other. A caller's own transport sends it wherever it sends
 * it, so the reveal states no destination and a host-bound token refuses it.
 */

const CANARY = 'LEAKED_TOKEN_infisical_destination';

function token(hosts?: string[]): SensitiveString<'credential'> {
  return hosts === undefined
    ? new SensitiveString(CANARY, 'credential', 'infisical-token')
    : new SensitiveString(CANARY, 'credential', 'infisical-token', { destinations: { hosts } });
}

/** A fetch that records what it was handed and answers 404. */
function recordingFetch() {
  return vi.fn((_url: URL | string | Request, _init?: RequestInit) =>
    Promise.resolve(new Response('{}', { status: 404 }))
  );
}

async function audited(call: () => Promise<unknown>): Promise<{
  error: unknown;
  tags: Record<string, unknown>[];
}> {
  const tags: Record<string, unknown>[] = [];
  let error: unknown;

  await withRevealContext(
    {
      name: 'destination-tags',
      auditReveal: (_value, _details, context: RevealContext) => {
        tags.push({ ...context.tags });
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

  return { error, tags };
}

function source(
  given: SensitiveString<'credential'>,
  fetch: typeof globalThis.fetch | undefined,
  transport?: InfisicalTransport
): InfisicalSecretSource {
  return new InfisicalSecretSource({
    token: given,
    cache: { ttl: 0 },
    projectId: 'p1',
    environment: 'prod',
    ...(transport === undefined ? { endpoint: 'https://infisical.example' } : { transport }),
    ...(fetch === undefined ? {} : { fetch }),
  });
}

const load = (s: InfisicalSecretSource) => s.getAll('/backend', { fallback: 'credential' });

describe('the token reveal through the default transport', () => {
  it("states the sink and the endpoint's host", async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() => load(source(token(), fetch)));

    expect(fetch).toHaveBeenCalled();
    expect(tags).toContainEqual(
      expect.objectContaining({ sink: 'http', host: 'infisical.example' })
    );
  });

  it('reaches the host a bound token names', async () => {
    const fetch = recordingFetch();
    const { error } = await audited(() => load(source(token(['infisical.example']), fetch)));

    expect(error).not.toBeInstanceOf(DestinationRestrictedError);
    expect(fetch).toHaveBeenCalled();
  });

  it('refuses a host the bound token does not name, before anything is sent', async () => {
    const fetch = recordingFetch();
    const { error } = await audited(() => load(source(token(['elsewhere.example']), fetch)));

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(String(error)).not.toContain(CANARY);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('states the default endpoint when none is given', async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() =>
      new InfisicalSecretSource({
        token: token(),
        cache: { ttl: 0 },
        projectId: 'p1',
        environment: 'prod',
        fetch,
      }).getAll('/backend', {
        fallback: 'credential',
      })
    );

    expect(tags).toContainEqual(
      expect.objectContaining({ sink: 'http', host: 'app.infisical.com' })
    );
  });
});

describe('the host stated is the one the request goes to', () => {
  it('with a port in the endpoint', async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() =>
      load(
        new InfisicalSecretSource({
          token: token(),
          cache: { ttl: 0 },
          projectId: 'p1',
          environment: 'prod',
          endpoint: 'https://infisical.example:8443/',
          fetch,
        })
      )
    );
    const sent = fetch.mock.calls[0]?.[0];

    expect(sent).toBeInstanceOf(URL);
    const sentTo = (sent as URL).host;

    expect(sentTo).toBe('infisical.example:8443');
    expect(tags.map((each) => each['host'])).toEqual([sentTo]);
  });

  it.each(['https://', 'http:///', 'infisical.example:8443', ' https://infisical.example '])(
    'refuses %j at construction, before the token is revealed',
    async (endpoint) => {
      const { error, tags } = await audited(() =>
        Promise.resolve(
          new InfisicalSecretSource({
            token: token(),
            projectId: 'p1',
            environment: 'prod',
            endpoint,
          })
        )
      );

      expect(error).toBeInstanceOf(TypeError);
      expect(String(error)).toContain('endpoint');
      expect(tags).toEqual([]);
    }
  );
});

describe("the token reveal through a caller's transport", () => {
  it('states no destination even when an endpoint is given beside it', async () => {
    const request = vi.fn(() => Promise.reject(new Error('not reached')));
    const transport = { request } as unknown as InfisicalTransport;
    const { error } = await audited(() =>
      load(
        new InfisicalSecretSource({
          token: token(['infisical.example']),
          cache: { ttl: 0 },
          projectId: 'p1',
          environment: 'prod',
          endpoint: 'https://infisical.example',
          transport,
        })
      )
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('states no destination, so a host-bound token refuses it', async () => {
    const request = vi.fn(() => Promise.reject(new Error('not reached')));
    const transport = { request } as unknown as InfisicalTransport;
    const { error } = await audited(() =>
      load(source(token(['infisical.example']), undefined, transport))
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('adds no sink or host tag to an unbound token', async () => {
    const request = vi.fn(() => Promise.reject(new Error('stop here')));
    const transport = { request } as unknown as InfisicalTransport;
    const { tags } = await audited(() => load(source(token(), undefined, transport)));

    expect(request).toHaveBeenCalled();
    expect(tags.length).toBeGreaterThan(0);
    expect(tags.every((each) => !('sink' in each) && !('host' in each))).toBe(true);
  });
});
