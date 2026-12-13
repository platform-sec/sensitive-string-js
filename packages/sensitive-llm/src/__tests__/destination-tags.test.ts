import { beforeEach, describe, expect, it } from 'vitest';
import {
  DestinationRestrictedError,
  SensitiveString,
  getPolicy,
  registerPolicy,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';

import { sendToExternal } from '../external.js';
import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';

/**
 * What `sendToExternal` states for core's destination binding.
 *
 * It returns a string for the caller to send, so it never sees the endpoint:
 * the sink is the name the caller gives, and a host is whatever the caller
 * puts in `tags`. What it does guarantee is that the sink tag is that name,
 * over a `sink` in the caller's tags or in the ambient context.
 */

const CANARY = 'LEAKED_SECRET_abc123xyz';

function bound(destinations: { sinks?: string[]; hosts?: string[] }): SensitiveString<'sensitive'> {
  return new SensitiveString(CANARY, 'sensitive', 'card', { destinations });
}

beforeEach(() => {
  resetPolicies();
  const policy = getPolicy('sensitive');
  registerPolicy(
    { ...policy, advisory: { ...policy.advisory, allowSendToExternal: true } },
    { overwrite: true }
  );
});

describe('sendToExternal', () => {
  it('tags the sink it was given, over a sink in its tags or the ambient context', () => {
    withRevealContext({ name: 'request', tags: { sink: 'anthropic' } }, () => {
      let thrown: unknown;

      try {
        sendToExternal(bound({ sinks: ['anthropic'] }), {
          sink: { name: 'openai' },
          reason: 'r',
          tags: { sink: 'anthropic' },
        });
      } catch (error) {
        thrown = error;
      }

      expect(thrown).toBeInstanceOf(DestinationRestrictedError);
      expect((thrown as DestinationRestrictedError).currentValue).toBe('openai');
      expect(String(thrown)).not.toContain(CANARY);
    });

    expect(
      sendToExternal(bound({ sinks: ['anthropic'] }), { sink: { name: 'anthropic' }, reason: 'r' })
    ).toBe(CANARY);
  });

  it('refuses a host-bound value when the caller states no host', () => {
    expect(() =>
      sendToExternal(bound({ hosts: ['api.anthropic.com'] }), {
        sink: { name: 'anthropic' },
        reason: 'r',
      })
    ).toThrow(DestinationRestrictedError);

    expect(
      sendToExternal(bound({ hosts: ['api.anthropic.com'] }), {
        sink: { name: 'anthropic' },
        reason: 'r',
        tags: { host: 'api.anthropic.com' },
      })
    ).toBe(CANARY);
  });
});
