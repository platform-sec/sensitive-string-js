import { describe, expect, it } from 'vitest';
import { Sensitive } from '@platform-sec/sensitive-string-core';
import { findUnsafeParameter, redactParameters } from '../parameters.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString. This
// package used to take one for plain data and store or send its marker.
function other(): Sensitive<'credential'> {
  return new Sensitive(CANARY, 'credential', 'api_key');
}

describe('a sensitive value of another class', () => {
  it('is an unsafe parameter, as a SensitiveString is', () => {
    expect(findUnsafeParameter([other()])).toEqual({ path: '0', kind: 'instance' });
    expect(findUnsafeParameter({ key: other() })).toMatchObject({ kind: 'instance' });
  });

  it('is censored in a logged parameter list', () => {
    expect(redactParameters([other(), 'plain'], false, '***')).toEqual(['***', 'plain']);
  });
});
