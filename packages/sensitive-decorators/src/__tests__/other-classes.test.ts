import { describe, expect, it } from 'vitest';
import {
  NotSensitiveStringError,
  Sensitive as SensitiveValue,
} from '@platform-sec/sensitive-string-core';
import type {
  SensitiveString,
  Sensitive as SensitiveValueType,
} from '@platform-sec/sensitive-string-core';
import { Sensitive } from '../sensitive.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString.
function other(): SensitiveValueType<'credential'> {
  return new SensitiveValue(CANARY, 'credential', 'api_key');
}

describe('a sensitive value of another class', () => {
  it('is refused by name when assigned to a decorated field', () => {
    class Account {
      @Sensitive('credential') accessor apiKey: string | SensitiveString<'credential'> =
        'placeholder';
    }

    const account = new Account();
    let caught: unknown;
    try {
      account.apiKey = other() as never;
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(NotSensitiveStringError);
    expect((caught as Error).message).not.toContain(CANARY);
  });
});
