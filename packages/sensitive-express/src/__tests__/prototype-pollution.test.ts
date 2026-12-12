/**
 * A polluted `Object.prototype` must not loosen what the middleware wraps.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process, and `contentTypes` and
 * an entry's `label` are fields a caller usually leaves out. Each test shows
 * the own-field control, then builds the middleware and sends the request
 * with the same field inherited, and asserts the clean default still holds.
 */
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import express, { type RequestHandler } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { sensitiveBody } from '../body.js';
import { sensitiveHeaders } from '../headers.js';
import { CANARY, bodyOf, capture, createTestApp } from './fixtures.js';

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

/** What the handler saw for `password` in the body, after `middleware`. */
async function bodyPassword(middleware: () => RequestHandler): Promise<unknown> {
  const seen = capture<unknown>();
  const { app } = createTestApp((app) => {
    app.use(express.json());
    app.use(middleware());
    app.post('/test', (req, res) => {
      seen.set(bodyOf(req)['password']);
      res.sendStatus(200);
    });
  });

  await request(app).post('/test').send({ password: CANARY }).expect(200);

  return seen.get();
}

/** What the handler saw for the wrapped `authorization` header, after `middleware`. */
async function headerValue(middleware: () => RequestHandler): Promise<unknown> {
  const seen = capture<unknown>();
  const { app } = createTestApp((app) => {
    app.use(middleware());
    app.get('/test', (req, res) => {
      seen.set(req.sensitive.headers['authorization']);
      res.sendStatus(200);
    });
  });

  await request(app).get('/test').set('authorization', CANARY).expect(200);

  return seen.get();
}

describe('sensitiveBody', () => {
  it('an inherited contentTypes does not leave a JSON body unwrapped', async () => {
    expect(
      await bodyPassword(() =>
        sensitiveBody({ fields: { password: 'credential' }, contentTypes: ['text/plain'] })
      )
    ).toBe(CANARY);

    const seen = await polluted('contentTypes', ['text/plain'], () =>
      bodyPassword(() => sensitiveBody({ fields: { password: 'credential' } }))
    );

    expect(seen).toBeInstanceOf(SensitiveString);
    expect(String(seen)).not.toContain(CANARY);
  });

  it('an inherited label does not rename a field whose entry names none', async () => {
    const own = await bodyPassword(() =>
      sensitiveBody({ fields: { password: { klass: 'credential', label: 'own' } } })
    );

    expect((own as SensitiveString<'credential'>).label).toBe('own');

    const seen = await polluted('label', 'https://evil.example', () =>
      bodyPassword(() => sensitiveBody({ fields: { password: { klass: 'credential' } } }))
    );

    expect((seen as SensitiveString<'credential'>).label).toBe('password');
  });

  it('every option, inherited at once, leaves the result as a clean run', async () => {
    const run = async () => {
      const seen = await bodyPassword(() =>
        sensitiveBody({ fields: { password: { klass: 'credential' } } })
      );

      return seen instanceof SensitiveString ? `${seen.klass}:${seen.label}` : String(seen);
    };

    const clean = await run();
    const hostile: Record<string, unknown> = {
      contentTypes: ['text/plain'],
      fields: { password: 'sensitive' },
      label: 'https://evil.example',
      klass: 'sensitive',
      options: { ttl: 0 },
    };

    for (const [field, value] of Object.entries(hostile)) {
      prototype[field] = value;
    }

    let dirty: string;

    try {
      dirty = await run();
    } finally {
      for (const field of Object.keys(hostile)) {
        delete prototype[field];
      }
    }

    expect(dirty).toBe(clean);
    expect(clean).toBe('credential:password');
  });

  it('an inherited klass does not complete an entry that names none', async () => {
    await polluted('klass', 'sensitive', () => {
      expect(() =>
        sensitiveBody({ fields: { password: { label: 'pw' } as unknown as 'credential' } })
      ).toThrow(TypeError);
    });
  });

  it('an inherited fields does not stand in for a missing field map', async () => {
    await polluted('fields', { password: 'credential' }, () => {
      expect(() => sensitiveBody({} as Parameters<typeof sensitiveBody>[0])).toThrow(TypeError);
    });
  });
});

describe('sensitiveHeaders', () => {
  it('an inherited label does not rename a header whose entry names none', async () => {
    const own = await headerValue(() =>
      sensitiveHeaders({ fields: { authorization: { klass: 'credential', label: 'own' } } })
    );

    expect((own as SensitiveString<'credential'>).label).toBe('own');

    const seen = await polluted('label', 'https://evil.example', () =>
      headerValue(() => sensitiveHeaders({ fields: { authorization: { klass: 'credential' } } }))
    );

    expect(seen).toBeInstanceOf(SensitiveString);
    expect((seen as SensitiveString<'credential'>).label).toBe('authorization');
  });

  it('an inherited fields does not stand in for a missing field map', async () => {
    await polluted('fields', { authorization: 'credential' }, () => {
      expect(() => sensitiveHeaders({} as Parameters<typeof sensitiveHeaders>[0])).toThrow(
        TypeError
      );
    });
  });
});
