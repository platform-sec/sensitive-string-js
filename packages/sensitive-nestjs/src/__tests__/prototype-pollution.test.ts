/**
 * A polluted `Object.prototype` must not loosen the context a handler runs in.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` into a plain
 * object puts a field on every object in the process. The interceptor merges
 * the factory's context with the handler's declared one, and either usually
 * names no `tags`. Each test shows the own-field control, then pollutes
 * `tags` and asserts a value bound to a principal is still refused.
 */
import 'reflect-metadata';
import type { CallHandler, ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  DestinationRestrictedError,
  SensitiveString,
  type RevealContext,
} from '@platform-sec/sensitive-string-core';
import { firstValueFrom, of } from 'rxjs';
import { describe, expect, test } from 'vitest';
import { REVEAL_CONTEXT_KEY } from '../constants.js';
import { SensitiveContextInterceptor } from '../interceptors/sensitive-context.interceptor.js';

const CANARY = 'LEAKED_SECRET_nest_pollution_6t5r4e';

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

/** A credential that may only be revealed under a context naming `svc-a`. */
const principalBound = (): SensitiveString<'credential'> =>
  new SensitiveString(CANARY, 'credential', 'token', {
    destinations: { principals: ['svc-a'] },
  });

/**
 * Run the interceptor with both contexts and reveal inside the handler,
 * answering with the revealed value or the name of the refusal.
 */
async function revealUnder(base: RevealContext, declared: RevealContext): Promise<string> {
  const handler = (): void => {};
  class Host {}

  Reflect.defineMetadata(REVEAL_CONTEXT_KEY, declared, handler);

  const context = {
    getHandler: () => handler,
    getClass: () => Host,
    switchToHttp: () => ({ getRequest: () => ({}) }),
  } as unknown as ExecutionContext;

  const value = principalBound();
  const next: CallHandler<string> = {
    handle: () => {
      try {
        return of(value.reveal());
      } catch (error) {
        return of(error instanceof DestinationRestrictedError ? 'refused' : String(error));
      }
    },
  };

  return firstValueFrom(
    new SensitiveContextInterceptor(new Reflector(), () => base).intercept(context, next)
  );
}

describe('SensitiveContextInterceptor', () => {
  test('an inherited tags is not merged into a context neither side tagged', async () => {
    expect(
      await revealUnder({ name: 'base', tags: { principal: 'svc-a' } }, { name: 'declared' })
    ).toBe(CANARY);
    expect(
      await revealUnder({ name: 'base' }, { name: 'declared', tags: { principal: 'svc-a' } })
    ).toBe(CANARY);
    expect(await revealUnder({ name: 'base' }, { name: 'declared' })).toBe('refused');

    await polluted('tags', { principal: 'svc-a' }, async () => {
      expect(await revealUnder({ name: 'base' }, { name: 'declared' })).toBe('refused');
    });
  });

  test("an inherited tags does not add a principal to one side's own tags", async () => {
    await polluted('tags', { principal: 'svc-a' }, async () => {
      expect(
        await revealUnder({ name: 'base', tags: { tenant: 't1' } }, { name: 'declared' })
      ).toBe('refused');
      expect(
        await revealUnder({ name: 'base' }, { name: 'declared', tags: { tenant: 't1' } })
      ).toBe('refused');
    });
  });
});
