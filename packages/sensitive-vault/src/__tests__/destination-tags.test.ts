import { describe, expect, it, vi } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';

import { VaultSecretSource } from '../source.js';
import type { VaultTransport } from '../transport.js';

/**
 * The tags core's destination binding reads, on the token reveal.
 *
 * With this package's own transport the token goes to the endpoint's host
 * over HTTP, and the reveal says so: a token built with `destinations` reaches
 * that host and no other. A caller's own transport sends it wherever it sends
 * it, so the reveal states no destination and a host-bound token refuses it.
 */

const CANARY = 'LEAKED_TOKEN_vault_destination';

function token(hosts?: string[]): SensitiveString<'credential'> {
  return hosts === undefined
    ? new SensitiveString(CANARY, 'credential', 'vault-token')
    : new SensitiveString(CANARY, 'credential', 'vault-token', { destinations: { hosts } });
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
  transport?: VaultTransport
): VaultSecretSource {
  return new VaultSecretSource({
    token: given,
    cache: { ttl: 0 },
    mounts: [{ path: 'kv', kv: 2 }],
    ...(transport === undefined ? { endpoint: 'https://vault.example:8200' } : { transport }),
    ...(fetch === undefined ? {} : { fetch }),
  });
}

const load = (s: VaultSecretSource) => s.getAll('kv/prod/db', { fallback: 'credential' });

describe('the token reveal through the default transport', () => {
  it("states the sink and the endpoint's host", async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() => load(source(token(), fetch)));

    expect(fetch).toHaveBeenCalled();
    expect(tags).toContainEqual(
      expect.objectContaining({ sink: 'http', host: 'vault.example:8200' })
    );
  });

  it('states the host the request is sent to', async () => {
    const fetch = recordingFetch();
    const { tags } = await audited(() => load(source(token(), fetch)));
    const sent = fetch.mock.calls[0]?.[0];

    expect(sent).toBeInstanceOf(URL);
    const sentTo = (sent as URL).host;

    expect(tags.map((each) => each['host'])).toEqual([sentTo]);
  });

  it('states it on the unwrap and the token renewal too', async () => {
    const fetch = recordingFetch();
    const bound = source(token(['vault.example:8200']), fetch);
    const wrapping = new SensitiveString(`${CANARY}_wrapping`, 'credential', 'wrapping', {
      destinations: { hosts: ['vault.example:8200'] },
    });
    const unwrapped = await audited(() => bound.unwrap(wrapping, { fallback: 'credential' }));
    const renewed = await audited(() => bound.renewToken());

    for (const { error, tags } of [unwrapped, renewed]) {
      expect(error).not.toBeInstanceOf(DestinationRestrictedError);
      expect(tags).toEqual([{ sink: 'http', host: 'vault.example:8200' }]);
    }
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('reaches the host a bound token names', async () => {
    const fetch = recordingFetch();
    const { error } = await audited(() => load(source(token(['vault.example:8200']), fetch)));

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
});

describe('an endpoint with no host to send the token to', () => {
  it.each(['https://', 'http:///', 'vault.example:8200', ' https://vault.example '])(
    'refuses %j at construction, before the token is revealed',
    async (endpoint) => {
      const { error, tags } = await audited(() =>
        Promise.resolve(new VaultSecretSource({ token: token(), endpoint }))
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
    const transport = { request } as unknown as VaultTransport;
    const { error } = await audited(() =>
      load(
        new VaultSecretSource({
          token: token(['vault.example:8200']),
          cache: { ttl: 0 },
          mounts: [{ path: 'kv', kv: 2 }],
          endpoint: 'https://vault.example:8200',
          transport,
        })
      )
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('states no destination, so a host-bound token refuses it', async () => {
    const request = vi.fn(() => Promise.reject(new Error('not reached')));
    const transport = { request } as unknown as VaultTransport;
    const { error } = await audited(() =>
      load(source(token(['vault.example:8200']), undefined, transport))
    );

    expect(error).toBeInstanceOf(DestinationRestrictedError);
    expect(request).not.toHaveBeenCalled();
  });

  it('adds no sink or host tag to an unbound token', async () => {
    const request = vi.fn(() => Promise.reject(new Error('stop here')));
    const transport = { request } as unknown as VaultTransport;
    const { tags } = await audited(() => load(source(token(), undefined, transport)));

    expect(request).toHaveBeenCalled();
    expect(tags.length).toBeGreaterThan(0);
    expect(tags.every((each) => !('sink' in each) && !('host' in each))).toBe(true);
  });
});
