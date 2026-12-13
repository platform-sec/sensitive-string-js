import { describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';

import { buildRevealContext, revealArgs } from '../args.js';

/**
 * What a Prisma argument reveal states about its destination: the sink
 * `prisma`, over whatever the ambient context said, and no host or proxy,
 * which an ambient context set for some other request must not supply.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';

function bound(destinations: {
  sinks?: string[];
  hosts?: string[];
}): SensitiveString<'credential'> {
  return new SensitiveString(CANARY, 'credential', 'token', { destinations });
}

describe('an argument reveal', () => {
  it('states the prisma sink, and a value bound to another sink refuses', () => {
    withRevealContext({ name: 'request', tags: { sink: 'http' } }, () => {
      expect(buildRevealContext({ model: 'User' }).tags?.['sink']).toBe('prisma');
      expect(revealArgs({ data: { token: bound({ sinks: ['prisma'] }) } })).toEqual({
        data: { token: CANARY },
      });
      expect(() => revealArgs({ data: { token: bound({ sinks: ['http'] }) } })).toThrow(
        DestinationRestrictedError
      );
    });
  });

  it('does not inherit an ambient host, so a value bound to that host is refused', () => {
    withRevealContext({ name: 'outbound call', tags: { host: 'api.partner.example' } }, () => {
      let thrown: unknown;

      try {
        revealArgs(
          { data: { token: bound({ hosts: ['api.partner.example'] }) } },
          {
            model: 'User',
            operation: 'create',
          }
        );
      } catch (error) {
        thrown = error;
      }

      expect(thrown).toBeInstanceOf(DestinationRestrictedError);
      expect((thrown as DestinationRestrictedError).currentValue).toBeUndefined();
      expect(String(thrown)).not.toContain(CANARY);
    });
  });

  it('does not inherit an ambient proxy', () => {
    withRevealContext({ name: 'outbound call', tags: { proxy: 'egress.example:3128' } }, () => {
      expect(buildRevealContext({}).tags?.['proxy']).toBeUndefined();
    });
  });
});
