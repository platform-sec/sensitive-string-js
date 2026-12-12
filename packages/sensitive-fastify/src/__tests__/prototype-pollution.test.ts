/**
 * A polluted `Object.prototype` must not loosen what the plugin wraps.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process. The plugin's options, a
 * route's `config.sensitive`, a field entry's `label` and the keyword's
 * `label` are all fields a caller usually leaves out. Each test shows the
 * own-field control, then pollutes the same field and asserts the clean
 * default still holds.
 *
 * The plugin reads its options when it is registered, so those tests pollute
 * around registration and stop before `inject`: light-my-request reads its own
 * options through the prototype chain, and a polluted `headers` or `body`
 * would change the request rather than test the plugin.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import type { FastifyInstance } from 'fastify';
import { describe, expect, test } from 'vitest';
import { sensitiveKeyword } from '../keyword.js';
import { sensitivePlugin } from '../plugin.js';
import type { SensitivePluginOptions, SensitiveRouteConfig } from '../types.js';
import { CANARY, buildPlainApp } from './fixtures.js';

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

/** Register the plugin and one route that hands back what its handler saw. */
async function registered(
  options: SensitivePluginOptions,
  config: { sensitive?: SensitiveRouteConfig } = {}
): Promise<{ app: FastifyInstance; seen: () => unknown }> {
  const app = buildPlainApp();
  let held: unknown;

  await app.register(sensitivePlugin, options);
  app.post('/login', { config }, (request, reply) => {
    held = (request.body as Record<string, unknown>)['password'];
    void reply.send({ ok: true });
  });
  await app.ready();

  return { app, seen: () => held };
}

/** Send one login body and describe what the handler saw for `password`. */
async function send(app: FastifyInstance, seen: () => unknown): Promise<string> {
  await app.inject({ method: 'POST', url: '/login', payload: { password: CANARY } });
  await app.close();

  const value = seen();

  return value instanceof SensitiveString ? `${value.klass}:${value.label}` : String(value);
}

describe('sensitivePlugin options', () => {
  test('an inherited contentTypes does not leave a JSON body unwrapped', async () => {
    const own = await registered({
      body: { password: 'credential' },
      contentTypes: ['text/plain'],
    });

    expect(await send(own.app, own.seen)).toBe(CANARY);

    const inherited = await polluted('contentTypes', ['text/plain'], () =>
      registered({ body: { password: 'credential' } })
    );

    expect(await send(inherited.app, inherited.seen)).toBe('credential:password');
  });

  test('an inherited label does not rename a field whose entry names none', async () => {
    const own = await registered({ body: { password: { klass: 'credential', label: 'own' } } });

    expect(await send(own.app, own.seen)).toBe('credential:own');

    const inherited = await polluted('label', 'https://evil.example', () =>
      registered({ body: { password: { klass: 'credential' } } })
    );

    expect(await send(inherited.app, inherited.seen)).toBe('credential:password');
  });

  test('every option, inherited at once, leaves the result as a clean run', async () => {
    const options = { body: { password: { klass: 'credential' as const } } };
    const clean = await registered(options);
    const expected = await send(clean.app, clean.seen);

    const hostile: Record<string, unknown> = {
      body: { password: 'sensitive' },
      contentTypes: ['text/plain'],
      headers: { authorization: 'sensitive' },
      context: 'https://evil.example',
      contextHook: 'https://evil.example',
      responseFilter: 'https://evil.example',
      label: 'https://evil.example',
      klass: 'sensitive',
    };

    for (const [field, value] of Object.entries(hostile)) {
      prototype[field] = value;
    }

    let dirty: Awaited<ReturnType<typeof registered>>;

    try {
      dirty = await registered(options);
    } finally {
      for (const field of Object.keys(hostile)) {
        delete prototype[field];
      }
    }

    expect(await send(dirty.app, dirty.seen)).toBe(expected);
    expect(expected).toBe('credential:password');
  });
});

describe('route config.sensitive', () => {
  test('an inherited sensitive does not reclassify a field the scope declared', async () => {
    const own = await registered(
      { body: { password: 'credential' } },
      { sensitive: { body: { password: 'sensitive' } } }
    );

    expect(await send(own.app, own.seen)).toBe('sensitive:password');

    // Read on the first request, so the pollution covers the request too.
    const result = await polluted('sensitive', { body: { password: 'sensitive' } }, async () => {
      const inherited = await registered({ body: { password: 'credential' } });

      return send(inherited.app, inherited.seen);
    });

    expect(result).toBe('credential:password');
  });

  test("an inherited body does not fill a route's sensitive config that names none", async () => {
    const result = await polluted('body', { password: 'sensitive' }, async () => {
      const inherited = await registered({ body: { password: 'credential' } }, { sensitive: {} });

      return send(inherited.app, inherited.seen);
    });

    expect(result).toBe('credential:password');
  });
});

describe('sensitiveKeyword', () => {
  const wrap = (schema: { klass: 'credential'; label?: string }): SensitiveString<'credential'> => {
    const parent: Record<string, unknown> = { password: CANARY };

    sensitiveKeyword.validate(schema, CANARY, undefined, {
      parentData: parent,
      parentDataProperty: 'password',
    });

    return parent['password'] as SensitiveString<'credential'>;
  };

  test('an inherited label does not rename a value whose schema names none', async () => {
    expect(wrap({ klass: 'credential', label: 'own' }).label).toBe('own');

    await polluted('label', 'https://evil.example', () => {
      const value = wrap({ klass: 'credential' });

      expect(value.label).toBe('password');
      expect(String(value)).not.toContain(CANARY);
    });
  });
});
