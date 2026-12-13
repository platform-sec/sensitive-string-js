import { afterEach, describe, expect, it } from 'vitest';
import { registerPolicy, SensitiveString } from '@platform-sec/sensitive-string-core';

import { resolveScrubPolicy } from '../policy.js';
import { scrubPayload } from '../walk.js';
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
  it('is counted once per string that carries one', () => {
    customMarkers();
    const constant = String(new SensitiveString(CANARY, 'credential'));
    const patterned = String(new SensitiveString(CANARY, 'sensitive'));

    const { report } = scrubPayload(
      { a: `auth failed for ${constant}`, b: `key ${patterned}`, c: 'nothing here' },
      resolveScrubPolicy({}),
      'event'
    );

    expect(report.markersSeen).toBe(2);
  });
});
