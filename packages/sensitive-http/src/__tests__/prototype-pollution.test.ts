/**
 * A polluted `Object.prototype` must not loosen what the shared pipeline does.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and every option this
 * package reads is one a caller usually leaves out. Each test pollutes one
 * field the way such a merge does and asserts the clean default still holds,
 * after an own-field control showing the same field, set by the caller, does
 * take effect. The last pollutes every remaining name at once and asserts the
 * prepared request matches a clean run.
 */
import { describe, expect, it } from 'vitest';
import { DestinationRestrictedError, SensitiveString } from '@platform-sec/sensitive-string-core';

import { apiKey, bearer } from '../auth.js';
import { buildAttemptContext } from '../context.js';
import { InsecureTransportError, MarkerLeakError } from '../errors.js';
import { assertNoMarker, containsMarker } from '../marker.js';
import { prepareRequest } from '../request.js';
import type { PrepareOptions, PreparedRequest } from '../request.js';
import type { OutgoingRequest, RequestDescriptor } from '../types.js';

const CANARY = 'LEAKED_SECRET_http_pollution_7u6y5t';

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

const base: PrepareOptions = { client: 'fetch', attempt: 1 };

const credential = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token');

/** A credential that may only be revealed under a context naming `svc-a`. */
const principalBound = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token', {
    destinations: { principals: ['svc-a'] },
  });

/** A credential that may only reach `api.example.com`, directly or through a proxy. */
const hostBound = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token', {
    destinations: { hosts: ['api.example.com'] },
  });

describe('prepareRequest options', () => {
  const plaintext = (options: PrepareOptions): PreparedRequest =>
    prepareRequest(
      {
        method: 'GET',
        url: 'http://api.example.com/x',
        headers: { Authorization: bearer(credential()) },
      },
      options
    );

  it('an inherited allowInsecureTransport does not reveal a credential into http://', async () => {
    expect(plaintext({ ...base, allowInsecureTransport: true }).headers['Authorization']).toBe(
      `Bearer ${CANARY}`
    );

    await polluted('allowInsecureTransport', true, () => {
      expect(() => plaintext(base)).toThrow(InsecureTransportError);
      // A wrapper hands in a spread copy of the caller's options, which inherits too.
      expect(() => plaintext({ ...{}, ...base })).toThrow(InsecureTransportError);
    });
  });

  it('an inherited allowedHosts does not open redirects for an unstripped credential', async () => {
    const redirects = (options: PrepareOptions) =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { 'x-api-key': apiKey(credential()) },
        },
        options
      ).redirects;

    expect(redirects({ ...base, allowedHosts: ['evil.example'] })).toEqual(['evil.example']);
    expect(redirects(base)).toBe(false);

    await polluted('allowedHosts', ['evil.example'], () => {
      expect(redirects(base)).toBe(false);
    });

    await polluted('allowedHosts', 'strip', () => {
      expect(redirects(base)).toBe(false);
    });
  });

  it('an inherited context does not name a principal the caller never named', async () => {
    const reveal = (options: PrepareOptions) =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { Authorization: bearer(principalBound()) },
        },
        options
      );

    expect(
      reveal({ ...base, context: { tags: { principal: 'svc-a' } } }).headers['Authorization']
    ).toBe(`Bearer ${CANARY}`);

    await polluted('context', { tags: { principal: 'svc-a' } }, () => {
      expect(() => reveal(base)).toThrow(DestinationRestrictedError);
    });
  });

  it("inherited tags are not spread into a caller's context that names none", async () => {
    const reveal = () =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { Authorization: bearer(principalBound()) },
        },
        { ...base, context: () => ({ name: 'own' }) }
      );

    await polluted('tags', { principal: 'svc-a' }, () => {
      expect(() => reveal()).toThrow(DestinationRestrictedError);
    });

    const objectContext = () =>
      prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { Authorization: bearer(principalBound()) },
        },
        { ...base, context: { name: 'own' } }
      );

    await polluted('tags', { principal: 'svc-a' }, () => {
      expect(() => objectContext()).toThrow(DestinationRestrictedError);
    });
  });

  it('the scan options it builds keep the percent-decoded scan on', async () => {
    const send = () =>
      prepareRequest(
        {
          method: 'POST',
          url: 'https://api.example.com/x',
          rawBody: 'a=%5BREDACTED%3Acredential%5D',
        },
        base
      );

    expect(send).toThrow(MarkerLeakError);

    await polluted('decodeForms', false, () => {
      expect(send).toThrow(MarkerLeakError);
    });
  });

  it('every other option, inherited, leaves the prepared request as a clean run makes it', () => {
    const run = () => {
      const prepared = prepareRequest(
        {
          method: 'GET',
          url: 'https://api.example.com/x',
          headers: { Authorization: bearer(credential()) },
          query: { q: '1' },
        },
        { ...base, context: { name: 'own' } }
      );

      return JSON.stringify({
        url: prepared.url,
        headers: prepared.headers,
        body: prepared.body,
        bodyText: prepared.bodyText,
        formText: prepared.formText,
        redirects: prepared.redirects,
        context: prepared.context,
        descriptor: prepared.descriptor,
      });
    };

    const clean = run();
    const hostile: Record<string, unknown> = {
      hop: 2,
      reason: 'https://evil.example',
      scanBase64: true,
      log: 'https://evil.example',
      maxRedirects: 0,
      retries: 9,
      responseFields: ['evil'],
      headers: { 'x-evil': 'https://evil.example' },
      query: { evil: 'https://evil.example' },
      body: { evil: true },
      form: { evil: 'https://evil.example' },
      rawBody: 'W1JFREFDVEVE',
      tags: { principal: 'evil' },
      name: 'https://evil.example',
    };

    for (const [field, value] of Object.entries(hostile)) {
      prototype[field] = value;
    }

    try {
      expect(run()).toBe(clean);
    } finally {
      for (const field of Object.keys(hostile)) {
        delete prototype[field];
      }
    }

    expect(clean).toContain(CANARY);
    expect(clean).not.toContain('evil');
  });
});

describe('the request a wrapper describes', () => {
  const describedRequest = (extra: Partial<OutgoingRequest> = {}): OutgoingRequest => ({
    method: 'GET',
    url: 'https://api.example.com/x',
    headers: { Authorization: bearer(hostBound()) },
    ...extra,
  });

  it('an inherited proxy is not tagged on the reveal', async () => {
    expect(() => prepareRequest(describedRequest({ proxy: 'evil.example:8080' }), base)).toThrow(
      DestinationRestrictedError
    );

    await polluted('proxy', 'evil.example:8080', () => {
      const prepared = prepareRequest(describedRequest(), base);

      expect(prepared.headers['Authorization']).toBe(`Bearer ${CANARY}`);
      expect(Object.hasOwn(prepared.descriptor, 'proxy')).toBe(false);
      expect(Object.hasOwn(prepared.context.tags ?? {}, 'proxy')).toBe(false);
    });

    // On a later hop the request is copied once more, to drop the query.
    await polluted('proxy', 'evil.example:8080', () => {
      const prepared = prepareRequest(describedRequest({ query: { q: '1' } }), { ...base, hop: 2 });

      expect(Object.hasOwn(prepared.context.tags ?? {}, 'proxy')).toBe(false);
    });
  });

  it('inherited headers, query and body are not added to the request', async () => {
    const run = () => {
      const prepared = prepareRequest({ method: 'GET', url: 'https://api.example.com/x' }, base);

      return JSON.stringify([prepared.url, prepared.headers, prepared.bodyText, prepared.formText]);
    };

    const clean = run();

    for (const [field, value] of Object.entries({
      headers: { 'x-evil': 'https://evil.example' },
      query: { evil: 'https://evil.example' },
      body: { evil: true },
      form: { evil: 'https://evil.example' },
    })) {
      await polluted(field, value, () => {
        expect(run()).toBe(clean);
      });
    }
  });
});

describe('buildAttemptContext', () => {
  const descriptor: RequestDescriptor = {
    method: 'GET',
    url: 'https://api.example.com/x',
    host: 'api.example.com',
    attempt: 1,
    hop: 1,
  };

  it('reads neither an inherited proxy nor inherited tags', async () => {
    expect(
      buildAttemptContext(
        { ...descriptor, proxy: 'evil.example:8080' },
        'fetch',
        undefined,
        undefined
      ).tags?.['proxy']
    ).toBe('evil.example:8080');

    await polluted('proxy', 'evil.example:8080', () => {
      const ctx = buildAttemptContext(descriptor, 'fetch', { name: 'own' }, undefined);

      expect(Object.hasOwn(ctx.tags ?? {}, 'proxy')).toBe(false);
    });

    await polluted('tags', { principal: 'svc-a' }, () => {
      const ctx = buildAttemptContext(descriptor, 'fetch', { name: 'own' }, undefined);

      expect(Object.hasOwn(ctx.tags ?? {}, 'principal')).toBe(false);
    });
  });
});

describe('assertNoMarker', () => {
  const encoded = 'a=%5BREDACTED%3Acredential%5D';

  it('an inherited decodeForms does not turn the percent-decoded scan off', async () => {
    expect(() => {
      assertNoMarker(encoded, 'body', { decodeForms: false });
    }).not.toThrow();

    await polluted('decodeForms', false, () => {
      expect(() => {
        assertNoMarker(encoded, 'body', { base64: false });
      }).toThrow(MarkerLeakError);
      expect(containsMarker(encoded, { base64: false })).toBe(true);
    });
  });

  it('an inherited base64 does not add a scan the caller did not ask for', async () => {
    expect(containsMarker('W1JFREFDVEVE', { base64: true })).toBe(true);

    await polluted('base64', true, () => {
      expect(containsMarker('W1JFREFDVEVE', {})).toBe(false);
    });
  });
});
