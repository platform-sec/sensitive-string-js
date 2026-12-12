/**
 * `null` as the options argument is no options, on every entry point, as it
 * was in 0.6.1. 0.7 had the constructor and `fromOptional()` read a property
 * of it and throw, while `fromBuffer()` took it.
 */

import { describe, expect, it } from 'vitest';
import { createSensitive, guardsOf } from '@platform-sec/sensitive-string-lite';
import { SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_null_options_2w3e4r';
const CTX = { name: 'null-options', reason: 'reading the value back' };
const NULL = null as never;

describe('null options', () => {
  it.each([
    ['the constructor', () => new SensitiveString(CANARY, 'credential', 'k', NULL)],
    ['fromOptional()', () => SensitiveString.fromOptional(CANARY, 'credential', 'k', NULL)],
    [
      'fromBuffer()',
      () => SensitiveString.fromBuffer(Buffer.from(CANARY), 'credential', 'k', NULL),
    ],
  ])('are no options for %s', (_name, make) => {
    const value = make();

    expect(value).not.toBeNull();
    expect(value?.reveal(CTX)).toBe(CANARY);
    expect(String(value)).not.toContain(CANARY);
  });

  it('give the same guards as no options at all', () => {
    expect(guardsOf(new SensitiveString(CANARY, 'credential', 'k', NULL))).toEqual(
      guardsOf(new SensitiveString(CANARY, 'credential', 'k'))
    );
  });

  it('are no options for a class from createSensitive() too', () => {
    const ApiKey = createSensitive({});

    expect(new ApiKey(CANARY, 'credential', 'k', NULL).reveal(CTX)).toBe(CANARY);
  });
});
