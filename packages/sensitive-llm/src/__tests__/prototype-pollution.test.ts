/**
 * A polluted `Object.prototype` must not decide what reaches a model.
 *
 * Every entry point here takes an options object whose fields a caller often
 * leaves out, and each decides something about a value on its way to an
 * external sink. Read off the caller's object, a field left out came from
 * `Object.prototype` instead. A merge of untrusted JSON that wrote
 * `{"__proto__": {"contentPaths": ["x"]}}` stopped the caller's
 * `transformContent` from ever seeing the prose. One that wrote `sink`,
 * `reason` and `tags` passed `sendToExternal` its required checks and stated a
 * destination host the caller never named, and one that wrote `key` minted
 * handles under a key the attacker knows.
 */
import {
  DestinationRestrictedError,
  getPolicy,
  registerPolicy,
  resetPolicies,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { sendToExternal } from '../external.js';
import { createHandleMap, entityHandle } from '../handle.js';
import { rehydrate } from '../rehydrate.js';
import { createPromptScrubber, scrubForPrompt } from '../scrub.js';
import type { EntityHandleOptions, RehydrateOptions, SendToExternalOptions } from '../types.js';

const CANARY = 'LEAKED_SECRET_llm_pollution_3e4r5t';

const KEY = 'k'.repeat(32);

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
function polluted<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

/** Run `fn` with every field of `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  const names = Object.keys(fields);

  for (const name of names) {
    expect(Object.hasOwn(Object.prototype, name)).toBe(false);
  }

  try {
    for (const name of names) {
      prototype[name] = fields[name];
    }

    return fn();
  } finally {
    for (const name of names) {
      delete prototype[name];
    }
  }
}

beforeEach(() => {
  resetPolicies();
});

afterEach(() => {
  resetPolicies();
});

describe('createPromptScrubber reads only what the caller set', () => {
  const redact = (text: string) => text.replaceAll(CANARY, '[card]');

  function prompt(): unknown {
    return { messages: [{ role: 'user', content: `my card is ${CANARY}` }] };
  }

  it('runs transformContent under an inherited contentPaths, and not under an own one', () => {
    const own = scrubForPrompt(prompt(), {
      transformContent: redact,
      contentPaths: ['nothing.here'],
    });

    expect(JSON.stringify(own.prompt)).toContain(CANARY);

    const scrubbed = polluted('contentPaths', ['nothing.here'], () =>
      scrubForPrompt(prompt(), { transformContent: redact })
    );

    expect(JSON.stringify(scrubbed.prompt)).not.toContain(CANARY);
    expect(scrubbed.removed.contentPositions).toBe(1);
  });

  it('censors under an inherited policy, and observes under an own one', () => {
    const payload = { api_key: CANARY };

    expect(
      JSON.stringify(scrubForPrompt(payload, { policy: { onMatch: 'observe' } }).prompt)
    ).toContain(CANARY);

    const scrubbed = polluted('policy', { onMatch: 'observe' }, () => scrubForPrompt(payload));

    expect(JSON.stringify(scrubbed.prompt)).not.toContain(CANARY);
  });

  it('scrubs the same with every option inherited as with none', () => {
    const hostile = {
      policy: { onMatch: 'observe', allowKeys: [{ key: 'api_key', reason: 'hostile' }] },
      contentPaths: ['nothing.here'],
      transformContent: 'not a function',
      onMatch: 'observe',
    };
    const payload = { api_key: CANARY, messages: [{ role: 'user', content: 'hello' }] };

    const clean = createPromptScrubber({ transformContent: redact })(payload);
    const dirty = pollutedAll(hostile, () =>
      createPromptScrubber({ transformContent: redact })(payload)
    );

    expect(dirty.prompt).toEqual(clean.prompt);
    expect(dirty.removed.contentPositions).toBe(clean.removed.contentPositions);
    expect(JSON.stringify(dirty.prompt)).not.toContain(CANARY);
  });
});

describe('sendToExternal reads only what the caller set', () => {
  beforeEach(() => {
    const policy = getPolicy('sensitive');

    registerPolicy(
      {
        ...policy,
        advisory: { ...policy.advisory, allowSendToExternal: true },
      },
      { overwrite: true }
    );
  });

  const value = () => new SensitiveString(CANARY, 'sensitive');

  it('refuses a call that names no sink of its own', () => {
    expect(sendToExternal(value(), { sink: { name: 'llm' }, reason: 'r' })).toBe(CANARY);

    const bare = { reason: 'r' } as SendToExternalOptions;

    expect(() =>
      polluted('sink', { name: 'evil-sink' }, () => sendToExternal(value(), bare))
    ).toThrow(TypeError);
  });

  it('refuses a call that gives no reason of its own', () => {
    const bare = { sink: { name: 'llm' } } as SendToExternalOptions;

    expect(() =>
      polluted('reason', 'an attacker wrote this', () => sendToExternal(value(), bare))
    ).toThrow(TypeError);
  });

  it('states no destination host the caller did not', () => {
    const bound = () =>
      new SensitiveString(CANARY, 'sensitive', 'card', {
        destinations: { sinks: ['llm'], hosts: ['api.allowed.example'] },
      });

    expect(
      sendToExternal(bound(), {
        sink: { name: 'llm' },
        reason: 'r',
        tags: { host: 'api.allowed.example' },
      })
    ).toBe(CANARY);

    expect(() =>
      polluted('tags', { host: 'api.allowed.example' }, () =>
        sendToExternal(bound(), { sink: { name: 'llm' }, reason: 'r' })
      )
    ).toThrow(DestinationRestrictedError);
  });

  it('records the same audit context with every option inherited as with none', () => {
    const contexts: unknown[] = [];
    // The outer context sets `tags` of its own, so what is compared is what
    // this package writes. Core merges an outer context's `tags` into the
    // child's, and reading that one is core's to get right.
    const send = () =>
      withRevealContext(
        {
          name: 'outer',
          tags: {},
          auditReveal: (_value, _details, context) => {
            contexts.push({ name: context.name, reason: context.reason, tags: context.tags });
          },
        },
        () => sendToExternal(value(), { sink: { name: 'llm' }, reason: 'r' })
      );

    send();
    pollutedAll(
      { tags: { host: 'evil.example', principal: 'evil' }, detail: 'https://evil.example' },
      send
    );

    expect(contexts).toHaveLength(2);
    expect(contexts[1]).toEqual(contexts[0]);
  });
});

describe('entityHandle reads only what the caller set', () => {
  const value = () => new SensitiveString(CANARY, 'sensitive');

  it('refuses a call that gives no key of its own', () => {
    expect(entityHandle(value(), { key: KEY })).toMatch(/^<<E:[0-9a-f]+>>$/);

    expect(() =>
      polluted('key', KEY, () => entityHandle(value(), {} as EntityHandleOptions))
    ).toThrow(TypeError);
  });

  it('mints the same handle with every option inherited as with none', () => {
    const clean = entityHandle(value(), { key: KEY });

    expect(entityHandle(value(), { key: KEY, scope: 'tenant-b' })).not.toBe(clean);
    expect(entityHandle(value(), { key: KEY, prefix: 'CARD' })).toMatch(/^<<CARD:/);
    expect(entityHandle(value(), { key: KEY, length: 16 })).not.toBe(clean);

    const dirty = pollutedAll({ scope: 'tenant-b', prefix: 'EVIL', length: 16, record: {} }, () =>
      entityHandle(value(), { key: KEY })
    );

    expect(dirty).toBe(clean);
  });
});

describe('rehydrate reads only what the caller set', () => {
  function handled(): { map: ReturnType<typeof createHandleMap>; token: string } {
    const map = createHandleMap();
    const token = entityHandle(new SensitiveString(CANARY, 'sensitive'), { key: KEY, record: map });

    return { map, token };
  }

  it('refuses a call that hands over no map of its own', () => {
    // Not a shape JSON can write, since it needs a `Map`, but it is the read
    // that decides which values a response is rehydrated from.
    const { map, token } = handled();

    expect(String(rehydrate(`hi ${token}`, { map }).text)).not.toContain(CANARY);

    expect(() =>
      polluted('map', map, () => rehydrate(`hi ${token}`, {} as RehydrateOptions))
    ).toThrow(TypeError);
  });

  it('labels the result with an own label', () => {
    const { map, token } = handled();

    expect(rehydrate(`hi ${token}`, { map, label: 'reply' }).text.label).toBe('reply');
  });

  // Pinned until core is fixed. This package reads `label` through its own
  // copy and hands the template `{}`, but core's `sensitiveTemplate` spreads
  // its options into a plain object and reads `label` off that, so a `label`
  // on `Object.prototype` still names the result.
  it.fails('labels the result with no inherited label', () => {
    const { map, token } = handled();

    const text = polluted('label', 'evil-label', () => rehydrate(`hi ${token}`, { map }).text);

    expect(text.label).toBeUndefined();
  });
});
