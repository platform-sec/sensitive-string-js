import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import { sensitiveColumn } from '../transformer.js';

/**
 * What a column write states for core's destination binding: the sink
 * `typeorm`, a constant naming this package, and no host. An ambient `host`
 * set for an outbound call in the same scope is not this write's destination.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';

function bound(destinations: {
  sinks?: string[];
  hosts?: string[];
}): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'api_key', { destinations });
}

describe('a column write', () => {
  it('reveals a value bound to the typeorm sink and refuses one bound to another', () => {
    const column = sensitiveColumn('credential', { table: 'users', column: 'api_key' });

    expect(column.to(bound({ sinks: ['typeorm'] }))).toBe(CANARY);
    expect(() => column.to(bound({ sinks: ['http'] }))).toThrow(DestinationRestrictedError);
  });

  it('refuses a host-bound value, even under an ambient context naming that host', () => {
    const column = sensitiveColumn('credential', { table: 'users', column: 'api_key' });

    withRevealContext({ name: 'outbound call', tags: { host: 'api.partner.example' } }, () => {
      let thrown: unknown;

      try {
        column.to(bound({ hosts: ['api.partner.example'] }));
      } catch (error) {
        thrown = error;
      }

      expect(thrown).toBeInstanceOf(DestinationRestrictedError);
      expect(String(thrown)).not.toContain(CANARY);
    });
  });
});
