import { afterEach, describe, expect, it } from 'vitest';
import { registerPolicy, SensitiveString } from '@platform-sec/sensitive-string-core';

import { findMarker } from '../testing.js';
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

describe("findMarker with a registered policy's own shape", () => {
  it('finds a constant marker raw and percent-encoded, and a patterned one', () => {
    customMarkers();
    const constant = String(new SensitiveString(CANARY, 'credential'));
    const patterned = String(new SensitiveString(CANARY, 'sensitive'));

    expect(findMarker(`authorization: Bearer ${constant}`)).toBe('<<withheld>>');
    expect(findMarker(`GET /?t=${encodeURIComponent(constant)}`)).toBe('%3C%3Cwithheld%3E%3E');
    expect(findMarker(`x-key: ${patterned}`)).toBe(patterned);
    expect(findMarker('authorization: Bearer real-token')).toBeUndefined();
  });
});
