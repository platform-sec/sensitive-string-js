import { afterEach, describe, expect, it } from 'vitest';
import { registerPolicy, SensitiveString } from '@platform-sec/sensitive-string-core';

import { carriesRedactionMarker, toChildEnv } from '../child.js';
import { ChildEnvRefusedError, type EnvRecord } from '../types.js';
import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';

const CANARY = 'LEAKED_SECRET_custom_marker_7y6t5r';

/** A deployment that renders credentials in a marker of its own. */
function customMarkers(): void {
  registerPolicy(
    { name: 'credential', redact: () => '<<withheld>>', requireConstantTimeEquals: true },
    { overwrite: true }
  );
  registerPolicy(
    {
      name: 'sensitive',
      redact: (value: string) => `##${value.length}##`,
      markerPattern: /##\d+##/,
    },
    { overwrite: true }
  );
}

afterEach(() => {
  resetPolicies();
});

describe("a marker in a registered policy's own shape", () => {
  it('is refused in a child environment, constant and patterned alike', () => {
    customMarkers();
    const constant = String(new SensitiveString(CANARY, 'credential'));
    const patterned = String(new SensitiveString(CANARY, 'sensitive'));

    expect(constant).toBe('<<withheld>>');
    expect(carriesRedactionMarker(`Bearer ${constant}`)).toBe(true);
    expect(carriesRedactionMarker(`key=${patterned}`)).toBe(true);
    const record = {
      fields: new Map(),
      plain: new Map([['TOKEN', `Bearer ${constant}`]]),
      names: ['TOKEN'],
      removed: [],
    } as unknown as EnvRecord;
    expect(() => toChildEnv(record, ['TOKEN'], { name: 'spawn' })).toThrow(ChildEnvRefusedError);
    expect(carriesRedactionMarker('Bearer real-token')).toBe(false);
  });
});
