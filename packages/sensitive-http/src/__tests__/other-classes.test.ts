import { describe, expect, it } from 'vitest';
import { NotSensitiveStringError, Sensitive } from '@platform-sec/sensitive-string-core';
import { revealHeaders, revealOutgoing } from '../reveal.js';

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

const CTX = { name: 'other-class-test', reason: 'a value of another class' };
const plan = { record: (): void => undefined };

describe('a sensitive value of another class', () => {
  it('is refused in a body rather than sent as its public fields', () => {
    refusal(() => revealOutgoing({ token: other() }, CTX, plan));
  });

  it('is refused in a header rather than sent as its marker', () => {
    refusal(() => revealHeaders({ authorization: other() } as never, CTX, plan, { base64: true }));
  });
});
