import 'reflect-metadata';
import type { ArgumentMetadata } from '@nestjs/common';
import { NotSensitiveStringError, Sensitive } from '@platform-sec/sensitive-string-core';
import { describe, expect, test } from 'vitest';
import { SensitiveTransformPipe } from '../pipes/sensitive-transform.pipe.js';
import { SensitiveValidationPipe } from '../pipes/sensitive-validation.pipe.js';
import { LoginDto } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString.
function other(): Sensitive<'credential'> {
  return new Sensitive(CANARY, 'credential', 'api_key');
}

function meta(metatype: unknown): ArgumentMetadata {
  return { type: 'body', metatype: metatype as ArgumentMetadata['metatype'], data: undefined };
}

describe('a sensitive value of another class', () => {
  test('is refused by name rather than walked as an object', () => {
    const dto = Object.assign(new LoginDto(), {
      email: 'user@example.com',
      password: 'a-long-password',
      clientId: 'web',
      extra: { nested: other() },
    });

    expect(() => new SensitiveTransformPipe().transform(dto, meta(LoginDto))).toThrow(
      NotSensitiveStringError
    );
  });

  test('is refused by name by SensitiveValidationPipe before it validates', async () => {
    const body = {
      email: 'user@example.com',
      password: 'a-long-password',
      clientId: 'web',
      extra: { nested: other() },
    };

    await expect(new SensitiveValidationPipe().transform(body, meta(LoginDto))).rejects.toThrow(
      NotSensitiveStringError
    );
  });
});
