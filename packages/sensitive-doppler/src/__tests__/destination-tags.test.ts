import { describe, expect, it, vi } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';

import { DopplerSecretSource } from '../source.js';
import type { DopplerTransport } from '../transport.js';

/**
 * The tags core's destination binding reads, on the token reveal.
 *
 * With this package's own transport the token goes to the endpoint's host
 * over HTTP, and the reveal says so: a token built with `destinations` reaches
 * that host and no other. A caller's own transport sends it wherever it sends
 * it, so the reveal states no destination and a host-bound token refuses it.
 */

const CANARY = 'LEAKED_TOKEN_doppler_destination';

function token(hosts?: string[]): SensitiveString<'credential'> {
  return hosts === undefined
    ? new SensitiveString(CANARY, 'credential', 'doppler-token')
    : new SensitiveString(CANARY, 'credential', 'doppler-token', { destinations: { hosts } });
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
  transport?: DopplerTransport
): DopplerSecretSource {
  return new DopplerSecretSource({
    token: given,
    cache: { ttl: 0 },
    project: 'app',
    ...(transport === undefined ? { endpoint: 'https://doppler.example' } : { transport }),
    ...(fetch === undefined ? {} : { fetch }),
  });
}

const load = (s: DopplerSecretSource) => s.getAll('db', { fallback: 'credential' });

describe('the token reveal through the default transport', () => {
  it("states the sink and the endpoint's host", async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() => load(source(token(), fetch)));

    expect(fetch).toHaveBeenCalled();
    expect(tags).toContainEqual(expect.objectContaining({ sink: 'http', host: 'doppler.example' }));
  });

  it('reaches the host a bound token names', async () => {
    const fetch = recordingFetch();
    const { error } = await audited(() => load(source(token(['doppler.example']), fetch)));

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
      new DopplerSecretSource({ token: token(), cache: { ttl: 0 }, project: 'app', fetch }).getAll(
        'db',
        {
          fallback: 'credential',
        }
      )
    );

    expect(tags).toContainEqual(expect.objectContaining({ sink: 'http', host: 'api.doppler.com' }));
  });
});

describe('the host stated is the one the request goes to', () => {
  it('with a port in the endpoint', async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() =>
      load(
        new DopplerSecretSource({
          token: token(),
          cache: { ttl: 0 },
          project: 'app',
          endpoint: 'https://doppler.example:8443/',
          fetch,
        })
      )
    );
    const sent = fetch.mock.calls[0]?.[0];

    expect(sent).toBeInstanceOf(URL);
    const sentTo = (sent as URL).host;

    expect(sentTo).toBe('doppler.example:8443');
    expect(tags.map((each) => each['host'])).toEqual([sentTo]);
  });

  it.each(['https://', 'http:///', 'doppler.example:8443', ' https://doppler.example '])(
    'refuses %j at construction, before the token is revealed',
    async (endpoint) => {
      const { error, tags } = await audited(() =>
        Promise.resolve(new DopplerSecretSource({ token: token(), project: 'app', endpoint }))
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
    const transport = { request } as unknown as DopplerTransport;
    const { error } = await audited(() =>
      load(
        new DopplerSecretSource({
          token: token(['doppler.example']),
          cache: { ttl: 0 },
          project: 'app',
          endpoint: 'https://doppler.example',
          transport,
        })
      )
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('states no destination, so a host-bound token refuses it', async () => {
    const request = vi.fn(() => Promise.reject(new Error('not reached')));
    const transport = { request } as unknown as DopplerTransport;
    const { error } = await audited(() =>
      load(source(token(['doppler.example']), undefined, transport))
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('adds no sink or host tag to an unbound token', async () => {
    const request = vi.fn(() => Promise.reject(new Error('stop here')));
    const transport = { request } as unknown as DopplerTransport;
    const { tags } = await audited(() => load(source(token(), undefined, transport)));

    expect(request).toHaveBeenCalled();
    expect(tags.length).toBeGreaterThan(0);
    expect(tags.every((each) => !('sink' in each) && !('host' in each))).toBe(true);
  });
});
