import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';

import { buildWriteContext } from '../context.js';
import type { WriteAttribution } from '../context.js';

/**
 * What a column write states about its destination, for core's binding.
 *
 * The sink is the consumer's name for itself (`drizzle`, `typeorm`), set on
 * every write over whatever the ambient context said. No consumer knows the
 * database's host, so a write states none, and it must not inherit one: an
 * ambient `host` or `proxy` tag describes some other request in the same scope,
 * and a value bound to that host would be revealed into the column under it.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';
const write: WriteAttribution = { sink: 'drizzle', operation: 'insert', column: 'token' };

function bound(destinations: {
  sinks?: string[];
  hosts?: string[];
}): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'token', { destinations });
}

describe('a column write', () => {
  it('states its own sink over an ambient one, and a value bound to another sink refuses', () => {
    withRevealContext({ name: 'request', tags: { sink: 'http' } }, () => {
      const context = buildWriteContext(write);

      expect(context.tags?.['sink']).toBe('drizzle');
      expect(bound({ sinks: ['drizzle'] }).reveal(context)).toBe(CANARY);
      expect(() => bound({ sinks: ['http'] }).reveal(context)).toThrow(DestinationRestrictedError);
    });
  });

  it('does not inherit an ambient host, so a value bound to that host is refused', () => {
    withRevealContext({ name: 'outbound call', tags: { host: 'api.partner.example' } }, () => {
      const context = buildWriteContext(write);
      let thrown: unknown;

      try {
        bound({ hosts: ['api.partner.example'] }).reveal(context);
      } catch (error) {
        thrown = error;
      }

      expect(thrown).toBeInstanceOf(DestinationRestrictedError);
      expect((thrown as DestinationRestrictedError).restriction).toBe('host');
      expect((thrown as DestinationRestrictedError).currentValue).toBeUndefined();
      expect(String(thrown)).not.toContain(CANARY);
    });
  });

  it('does not inherit an ambient proxy', () => {
    withRevealContext({ name: 'outbound call', tags: { proxy: 'egress.example:3128' } }, () => {
      expect(buildWriteContext(write).tags?.['proxy']).toBeUndefined();
    });
  });

  it('keeps an ambient principal, which names who is writing rather than where', () => {
    withRevealContext({ name: 'request', tags: { principal: 'svc-billing' } }, () => {
      const context = buildWriteContext(write);
      const value = new SensitiveString(CANARY, 'credential', 'token', {
        destinations: { sinks: ['drizzle'], principals: ['svc-billing'] },
      });

      expect(value.reveal(context)).toBe(CANARY);
    });
  });

  it('takes a host a consumer states from its own connection', () => {
    withRevealContext({ name: 'request', tags: { host: 'api.partner.example' } }, () => {
      const context = buildWriteContext({ ...write, tags: { host: 'db.internal:5432' } });

      expect(context.tags?.['host']).toBe('db.internal:5432');
      expect(bound({ hosts: ['db.internal:5432'] }).reveal(context)).toBe(CANARY);
    });
  });
});
