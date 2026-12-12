/**
 * `isSensitiveStringValue()`: the check for code that takes SensitiveString
 * values only. Every other sensitive value is refused rather than answered
 * `false`, which the integrations took to mean plain data.
 *
 * A second evaluation of lite's sources stands in for another copy, as in
 * `copy-brand.test.ts`.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import * as lite from '@platform-sec/sensitive-string-lite';
import {
  ForeignCopyError,
  NotSensitiveStringError,
  Sensitive,
  SensitiveString,
  isSensitiveStringValue,
  isSensitiveValue,
} from '../index.js';

const CANARY = 'LEAKED_SECRET_check_8u7y6t';

afterEach(() => {
  vi.resetModules();
});

/** Call, expect a throw, and return what was thrown. */
function thrownBy(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error('expected a throw');
}

describe('isSensitiveStringValue', () => {
  it('answers true for a SensitiveString', () => {
    expect(isSensitiveStringValue(new SensitiveString(CANARY, 'credential'), 'op')).toBe(true);
  });

  it.each([
    ['a string', CANARY],
    ['a plain object', { klass: 'credential', label: 'api_key' }],
    ['null', null],
    ['undefined', undefined],
    ['a number', 7],
  ])('answers false for %s, which is not sensitive at all', (_name, value) => {
    expect(isSensitiveStringValue(value, 'op')).toBe(false);
  });

  it('refuses a value of the base class, naming the operation and not the value', () => {
    const error = thrownBy(() =>
      isSensitiveStringValue(new Sensitive(CANARY, 'credential', 'api_key'), 'toDriver')
    );

    expect(error).toBeInstanceOf(NotSensitiveStringError);
    expect(error).toMatchObject({ code: 'not-sensitive-string', operation: 'toDriver' });
    expect((error as Error).message).toMatch(/^toDriver: /);
    expect((error as Error).message).not.toContain(CANARY);
  });

  it('refuses a value of a class from createSensitive(), whatever its marker', () => {
    const ApiKey = lite.createSensitive({
      policies: { credential: { name: 'credential', redact: () => '[api-key]' } },
    });

    expect(
      thrownBy(() => isSensitiveStringValue(new ApiKey(CANARY, 'credential'), 'op'))
    ).toBeInstanceOf(NotSensitiveStringError);
  });

  it('refuses a value of another copy with ForeignCopyError', async () => {
    vi.resetModules();
    const second = await import('@platform-sec/sensitive-string-lite');
    const foreign = new second.Sensitive(CANARY, 'credential', 'api_key');

    const error = thrownBy(() => isSensitiveStringValue(foreign, 'toDriver'));

    expect(error).toBeInstanceOf(ForeignCopyError);
    expect((error as Error).message).not.toContain(CANARY);
  });
});

describe('isSensitiveValue', () => {
  it('is exported from both roots, as one function', () => {
    expect(isSensitiveValue).toBe(lite.isSensitiveValue);
  });

  it('answers true for a value of any class and false for plain data', () => {
    expect(isSensitiveValue(new SensitiveString(CANARY, 'credential'), 'op')).toBe(true);
    expect(isSensitiveValue(new Sensitive(CANARY, 'credential'), 'op')).toBe(true);
    expect(isSensitiveValue({ klass: 'credential' }, 'op')).toBe(false);
  });
});
