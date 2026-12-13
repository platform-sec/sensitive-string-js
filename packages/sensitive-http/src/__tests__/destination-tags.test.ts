import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import type { RevealContext } from '@platform-sec/sensitive-string-core';

import { apiKey } from '../auth.js';
import { prepareRequest } from '../request.js';

/**
 * Where the tags core's destination binding reads come from, in the layer
 * every client shares.
 *
 * `sink` and `host` are written from the request URL on every attempt, after
 * whatever the caller or the ambient context said, so neither can state a
 * destination the request is not going to. `proxy` is the one tag a context
 * can still add, and it can only add a constraint: the binding reads it as a
 * second machine that has to be allowed too.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';
const base = { client: 'test', attempt: 1 } as const;

function boundTo(...hosts: string[]): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_token', { destinations: { hosts } });
}

function boundToSink(sink: string): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_token', {
    destinations: { sinks: [sink] },
  });
}

function refusal(run: () => unknown): DestinationRestrictedError | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof DestinationRestrictedError) {
      return error;
    }
    throw error;
  }

  return undefined;
}

describe('the host and sink tags', () => {
  it("are the request's, whatever the caller's context option says", () => {
    const thrown = refusal(() =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://other.example.com/x',
          headers: { 'x-api-key': apiKey(boundTo('api.example.com')) },
        },
        {
          ...base,
          context: { name: 'caller', tags: { host: 'api.example.com', sink: 'vault' } },
        }
      )
    );

    expect(thrown?.restriction).toBe('host');
    expect(thrown?.currentValue).toBe('other.example.com');
  });

  it("are the request's, whatever the ambient context says", () => {
    let thrown: DestinationRestrictedError | undefined;

    withRevealContext({ name: 'ambient', tags: { host: 'api.example.com', sink: 'vault' } }, () => {
      thrown = refusal(() =>
        prepareRequest(
          {
            method: 'GET',
            url: 'https://other.example.com/x',
            headers: { 'x-api-key': apiKey(boundTo('api.example.com')) },
          },
          base
        )
      );
    });

    expect(thrown?.currentValue).toBe('other.example.com');

    // And the sink is always `http`, so a value bound to another sink refuses.
    withRevealContext({ name: 'ambient', tags: { sink: 'vault' } }, () => {
      thrown = refusal(() =>
        prepareRequest(
          {
            method: 'GET',
            url: 'https://api.example.com/x',
            headers: { 'x-api-key': apiKey(boundToSink('vault')) },
          },
          base
        )
      );
    });

    expect(thrown?.restriction).toBe('sink');
    expect(thrown?.currentValue).toBe('http');
  });

  it('host is URL.host: lowercased, punycode, port kept, userinfo dropped', () => {
    const seen: unknown[] = [];
    const context = {
      name: 'x',
      auditReveal: (_v: unknown, _d: unknown, ctx: RevealContext) => {
        seen.push(ctx.tags?.['host']);
      },
    };

    // Bound to the forms `URL.host` spells, so each reveal passes and is
    // audited with the tag it was checked against.
    const bound = boundTo('api.example.com', 'xn--bcher-kva.example', 'api.example.com:8443');

    for (const url of [
      'https://API.Example.COM/x',
      'https://user:pass@api.example.com/x',
      'https://bücher.example/x',
      'https://api.example.com:8443/x',
    ]) {
      prepareRequest(
        { method: 'GET', url, headers: { 'x-api-key': apiKey(bound) } },
        { ...base, context }
      );
    }

    expect(seen).toEqual([
      'api.example.com',
      'api.example.com',
      'xn--bcher-kva.example',
      'api.example.com:8443',
    ]);
  });
});

describe('the proxy tag', () => {
  it('from a context, on a direct request, is kept, and can only refuse', () => {
    // A context that says the bytes go through a proxy is believed: it adds a
    // machine the binding has to allow, and never removes one.
    let thrown: DestinationRestrictedError | undefined;

    withRevealContext({ name: 'ambient', tags: { proxy: 'egress.corp.example:3128' } }, () => {
      thrown = refusal(() =>
        prepareRequest(
          {
            method: 'GET',
            url: 'https://api.example.com/x',
            headers: { 'x-api-key': apiKey(boundTo('api.example.com')) },
          },
          base
        )
      );
    });

    expect(thrown?.restriction).toBe('proxy');
  });

  it("the client's resolved proxy replaces one a context stated", () => {
    const thrown = refusal(() =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { 'x-api-key': apiKey(boundTo('api.example.com', 'egress.corp.example:3128')) },
          proxy: 'other-proxy.example:8080',
        },
        { ...base, context: { name: 'caller', tags: { proxy: 'egress.corp.example:3128' } } }
      )
    );

    expect(thrown?.restriction).toBe('proxy');
    expect(thrown?.currentValue).toBe('other-proxy.example:8080');
  });
});
