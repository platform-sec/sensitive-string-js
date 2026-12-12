import { describe, expect, it } from 'vitest';
import { NotSensitiveStringError, Sensitive } from '@platform-sec/sensitive-string-core';
import { revealArgs } from '../args.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString. This
// package used to take one for plain data and store or send its marker.
function other(): Sensitive<'credential'> {
  return new Sensitive(CANARY, 'credential', 'api_key');
}

/** Run, expect the refusal, and check it does not carry the value. */
function refusal(run: () => unknown): NotSensitiveStringError {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(NotSensitiveStringError);
  expect((caught as Error).message).not.toContain(CANARY);
  return caught as NotSensitiveStringError;
}

describe('a sensitive value of another class', () => {
  it('is refused in query arguments rather than handed to Prisma to copy', () => {
    refusal(() =>
      revealArgs(
        { data: { apiKey: other() } },
        { operation: 'create', name: 'other-class-test', reason: 'a value of another class' }
      )
    );
  });
});
