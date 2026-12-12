import { describe, expect, it } from 'vitest';
import { Sensitive } from '@platform-sec/sensitive-string-core';
import { carriesRedactionMarker } from '../child.js';

const CANARY = 'LEAKED_SECRET_other_class_5r4e3w';

// A value of the base class, Sensitive, as a class from createSensitive() or
// bindSensitive() makes: a sensitive value that is not a SensitiveString. This
// package used to take one for plain data and store or send its marker.
function other(): Sensitive<'credential'> {
  return new Sensitive(CANARY, 'credential', 'api_key');
}

describe('a sensitive value of another class', () => {
  it('carries a redaction marker, as a SensitiveString does', () => {
    expect(carriesRedactionMarker(other())).toBe(true);
  });
});
