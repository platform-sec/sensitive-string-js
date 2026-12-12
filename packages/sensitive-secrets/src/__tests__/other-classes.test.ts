import { describe, expect, it } from 'vitest';
import { NotSensitiveStringError, Sensitive } from '@platform-sec/sensitive-string-core';
import { put } from '../write.js';
import { FakeSecretSource } from './fake-source.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString. This
// package used to take one for plain data and store or send its marker.
function other(): Sensitive<'credential'> {
  return new Sensitive(CANARY, 'credential', 'api_key');
}

const CONTEXT = { name: 'rotate-db-credential', reason: 'scheduled rotation' };

describe('a sensitive value of another class', () => {
  it('is refused by put() rather than written as an object', async () => {
    const source = FakeSecretSource.of({
      'prod/db': { payload: { kind: 'string', value: 'old' } },
    });

    await expect(
      put(source, 'prod/db', other() as never, { context: CONTEXT })
    ).rejects.toBeInstanceOf(NotSensitiveStringError);
    expect(source.writes).toHaveLength(0);
  });

  it('is refused in a provider payload rather than walked as an object', async () => {
    const source = FakeSecretSource.of({
      'prod/db': { payload: { kind: 'map', value: { password: other() } } },
    });

    await expect(
      source.getJson('prod/db', { fields: { password: 'credential' } })
    ).rejects.toBeInstanceOf(NotSensitiveStringError);
  });
});
