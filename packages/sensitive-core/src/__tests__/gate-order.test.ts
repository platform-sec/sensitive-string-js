/**
 * The order the raw-value gate and `renew()` refuse in, pinned before the gate
 * becomes a pipeline of guards that separate modules contribute.
 *
 * Each case builds a value that two adjacent checks would both refuse and asserts
 * which refusal comes out, and that nothing after it ran: no policy hook, no audit
 * record, no charge against a budget. A refused read is not a reveal, and the
 * order decides which reason a caller is told when several hold at once, so a
 * revocation is never reported as an expiry that invites a renewal.
 *
 * The gate today, for an exposing read: redaction scope, cleared, revoked,
 * expired, environment, destination, release, budget, policy, audit hook, charge.
 * `renew()`: cleared, derived, revoked, environment, the renewal plan, policy,
 * audit hook, the deadline moves.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ClearedSensitiveValueError,
  DestinationRestrictedError,
  EnvironmentRestrictedError,
  ExpiredSensitiveValueError,
  RenewalNotAllowedError,
  RevealDuringRedactionError,
  RevealLimitExceededError,
  RevokedSensitiveValueError,
  SensitiveString,
  UnreleasedSensitiveValueError,
  getPolicy,
  pruneRevocations,
  registerPolicy,
  revokeByLabel,
  setEnvironmentInfo,
} from '../index.js';
import { safeStringify } from '../entry/redact.js';
import type { RevealAccess, RevealContext, SensitiveStringOptions } from '../index.js';
// Internal: the one way to hold an unreleased state and a spent budget in one
// value. Every public derivation reads its sources through the gate, so a source
// whose release has not settled cannot be derived from, and a root value whose
// release has not settled cannot have spent anything.
import { deriveSensitiveString } from '../../../sensitive-lite/src/sensitive-string.js';
import { resetEnvironmentInfo, resetPolicies } from '../testing.js';

const CANARY = 'GATE_ORDER_CANARY_8e21';

/** A verification that never settles, so the value it guards stays unreleased. */
const NEVER = new Promise<boolean>(() => undefined);

/** Refused by a process declared as `production`. */
const RESTRICTED: SensitiveStringOptions['restrictions'] = { allowedEnvironments: ['staging'] };

/** Refused by a context whose `sink` tag is anything but `vault`. */
const BOUND: SensitiveStringOptions['destinations'] = { sinks: ['vault'] };

const START = new Date('2026-12-10T12:00:00.000Z');

interface Probe {
  readonly ctx: RevealContext;
  readonly audit: ReturnType<typeof vi.fn>;
  readonly policyCalls: RevealAccess[];
}

/**
 * Install a policy hook on `sensitive` that records the access it is asked
 * about and refuses when `refuse` says so, and a context whose audit hook
 * records. The context names the `log` sink, which `BOUND` refuses.
 */
function probe(refuse: (access: RevealAccess) => boolean = () => false): Probe {
  const policyCalls: RevealAccess[] = [];
  registerPolicy(
    {
      ...getPolicy('sensitive'),
      checkRevealAllowed: (_ctx, _value, access) => {
        policyCalls.push(access);
        if (refuse(access)) {
          throw new Error(`policy refused ${access}`);
        }
      },
    },
    { overwrite: true }
  );
  const audit = vi.fn();
  return {
    ctx: { name: 'gate-order', auditReveal: audit, tags: { sink: 'log' } },
    audit,
    policyCalls,
  };
}

function caught(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected a refusal');
}

describe('the raw-value gate refuses in a fixed order', () => {
  beforeEach(() => {
    resetPolicies();
    resetEnvironmentInfo();
    pruneRevocations(Date.now() + 1);
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
    resetPolicies();
    resetEnvironmentInfo();
    pruneRevocations(Date.now() + 1);
  });

  it('reports the redaction scope ahead of a clear', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'scope-over-cleared');
    value.clear();
    let refusal: unknown;

    const output = safeStringify({
      dto: {
        toJSON() {
          refusal = caught(() => value.reveal());
          return 'dto';
        },
      },
    });

    expect(refusal).toBeInstanceOf(RevealDuringRedactionError);
    expect(output).not.toContain(CANARY);
  });

  it('reports a clear ahead of a revocation', () => {
    const { ctx, audit, policyCalls } = probe();
    const value = new SensitiveString(CANARY, 'sensitive', 'cleared-over-revoked');
    value.clear(ctx);
    audit.mockClear();
    revokeByLabel('cleared-over-revoked', 'compromised');

    expect(caught(() => value.reveal(ctx))).toBeInstanceOf(ClearedSensitiveValueError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports a revocation ahead of an expiry', () => {
    const { ctx, audit, policyCalls } = probe();
    const value = new SensitiveString(CANARY, 'sensitive', 'revoked-over-expired', { ttl: 1_000 });
    revokeByLabel('revoked-over-expired', 'compromised');
    vi.advanceTimersByTime(2_000);

    expect(value.isExpired()).toBe(true);
    expect(caught(() => value.reveal(ctx))).toBeInstanceOf(RevokedSensitiveValueError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports an expiry ahead of an environment restriction', () => {
    const { ctx, audit, policyCalls } = probe();
    setEnvironmentInfo({ environment: 'production' });
    const value = new SensitiveString(CANARY, 'sensitive', 'expired-over-environment', {
      ttl: 1_000,
      restrictions: RESTRICTED,
    });
    vi.advanceTimersByTime(2_000);

    expect(caught(() => value.reveal(ctx))).toBeInstanceOf(ExpiredSensitiveValueError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports an environment restriction ahead of a destination', () => {
    const { ctx, audit, policyCalls } = probe();
    setEnvironmentInfo({ environment: 'production' });
    const value = new SensitiveString(CANARY, 'sensitive', 'environment-over-destination', {
      restrictions: RESTRICTED,
      destinations: BOUND,
    });

    expect(caught(() => value.reveal(ctx))).toBeInstanceOf(EnvironmentRestrictedError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports a destination ahead of an unsettled release', () => {
    const { ctx, audit, policyCalls } = probe();
    const value = new SensitiveString(CANARY, 'sensitive', 'destination-over-release', {
      destinations: BOUND,
      releasedBy: NEVER,
    });

    expect(caught(() => value.reveal(ctx))).toBeInstanceOf(DestinationRestrictedError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports an unsettled release ahead of a spent budget', () => {
    const { ctx, audit, policyCalls } = probe();
    const spent = new SensitiveString(CANARY, 'sensitive', 'spent', { maxReveals: 1 });
    spent.reveal(ctx);
    const waiting = new SensitiveString('-tail', 'sensitive', 'waiting', { releasedBy: NEVER });
    const both = deriveSensitiveString(`${CANARY}-tail`, 'sensitive', 'both', [spent, waiting]);
    audit.mockClear();
    policyCalls.length = 0;

    expect(caught(() => spent.reveal(ctx))).toBeInstanceOf(RevealLimitExceededError);
    expect(caught(() => both.reveal(ctx))).toBeInstanceOf(UnreleasedSensitiveValueError);
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('reports a spent budget ahead of the policy, which is never asked', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'budget-over-policy', {
      maxReveals: 1,
    });
    value.reveal(probe().ctx);
    const refusing = probe(() => true);

    expect(caught(() => value.reveal(refusing.ctx))).toBeInstanceOf(RevealLimitExceededError);
    expect(refusing.policyCalls).toEqual([]);
    expect(refusing.audit).not.toHaveBeenCalled();
  });

  it('asks the policy ahead of the audit hook, and a refusal is neither audited nor charged', () => {
    const { ctx, audit, policyCalls } = probe(() => true);
    const value = new SensitiveString(CANARY, 'sensitive', 'policy-over-audit', {
      maxReveals: 1,
    });

    expect(caught(() => value.reveal(ctx))).toMatchObject({ message: 'policy refused expose' });
    expect(policyCalls).toEqual(['expose']);
    expect(audit).not.toHaveBeenCalled();
    expect(value.revealCount).toBe(0);
    expect(value.revealsRemaining).toBe(1);
  });

  it('charges the budget only after the audit hook returns', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'audit-before-charge', {
      maxReveals: 1,
    });
    const throwing: RevealContext = {
      name: 'gate-order',
      auditReveal: () => {
        throw new Error('audit sink down');
      },
    };

    expect(caught(() => value.reveal(throwing))).toMatchObject({ message: 'audit sink down' });
    expect(value.revealCount).toBe(0);
    expect(value.isExhausted()).toBe(false);
    expect(value.reveal({ name: 'gate-order' })).toBe(CANARY);
    expect(value.isExhausted()).toBe(true);
  });

  it('runs the policy, the audit hook and the charge once each, in that order', () => {
    const order: string[] = [];
    registerPolicy(
      {
        ...getPolicy('sensitive'),
        checkRevealAllowed: (_ctx, _value, access) => {
          order.push(`policy:${access}`);
        },
      },
      { overwrite: true }
    );
    const value = new SensitiveString(CANARY, 'sensitive', 'sequence', { maxReveals: 2 });

    value.reveal({
      name: 'gate-order',
      auditReveal: (seen) => {
        order.push(`audit:${String((seen as SensitiveString).revealCount)}`);
      },
    });

    expect(order).toEqual(['policy:expose', 'audit:0']);
    expect(value.revealCount).toBe(1);
  });
});

describe('equals() runs the gate as a comparison', () => {
  beforeEach(() => {
    resetPolicies();
    resetEnvironmentInfo();
  });

  afterEach(() => {
    resetPolicies();
    resetEnvironmentInfo();
  });

  it('is neither checked against destinations, nor held by a release, nor charged', () => {
    const { ctx, audit, policyCalls } = probe();
    const value = new SensitiveString(CANARY, 'sensitive', 'compare', {
      maxReveals: 1,
      destinations: BOUND,
      releasedBy: NEVER,
    });

    expect(value.equals(CANARY, ctx)).toBe(true);
    expect(value.equals('wrong', ctx)).toBe(false);
    expect(policyCalls).toEqual(['compare', 'compare']);
    expect(audit).not.toHaveBeenCalled();
    expect(value.revealCount).toBe(0);
    expect(value.revealsRemaining).toBe(1);
  });

  it('is still refused by a spent budget no more than by an unspent one', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'compare-spent', { maxReveals: 1 });
    value.reveal({ name: 'gate-order' });

    expect(value.isExhausted()).toBe(true);
    expect(value.equals(CANARY)).toBe(true);
  });

  it('is refused by an environment restriction', () => {
    setEnvironmentInfo({ environment: 'production' });
    const value = new SensitiveString(CANARY, 'sensitive', 'compare-restricted', {
      restrictions: RESTRICTED,
    });

    expect(caught(() => value.equals(CANARY))).toBeInstanceOf(EnvironmentRestrictedError);
  });
});

describe('renew() refuses in a fixed order', () => {
  const RENEWABLE: SensitiveStringOptions = { ttl: 60_000, allowRenewal: true };

  beforeEach(() => {
    resetPolicies();
    resetEnvironmentInfo();
    pruneRevocations(Date.now() + 1);
    vi.useFakeTimers();
    vi.setSystemTime(START);
  });

  afterEach(() => {
    vi.useRealTimers();
    resetPolicies();
    resetEnvironmentInfo();
    pruneRevocations(Date.now() + 1);
  });

  it('reports a clear ahead of a derivative', () => {
    const { ctx } = probe();
    const source = new SensitiveString(CANARY, 'sensitive', 'renew-cleared', RENEWABLE);
    const derived = source.substring(0, 4, ctx);
    derived.clear(ctx);

    expect(caught(() => derived.renew(1_000, {}, ctx))).toBeInstanceOf(ClearedSensitiveValueError);
  });

  it('reports a derivative ahead of a revocation', () => {
    const { ctx } = probe();
    const source = new SensitiveString(CANARY, 'sensitive', 'renew-derived', RENEWABLE);
    const derived = source.substring(0, 4, ctx);
    revokeByLabel('renew-derived', 'compromised');

    expect(caught(() => derived.renew(1_000, {}, ctx))).toMatchObject({
      constructor: RenewalNotAllowedError,
      reason: 'derived',
    });
  });

  it('reports a revocation ahead of an environment restriction', () => {
    const { ctx } = probe();
    setEnvironmentInfo({ environment: 'production' });
    const value = new SensitiveString(CANARY, 'sensitive', 'renew-revoked', {
      ...RENEWABLE,
      restrictions: RESTRICTED,
    });
    revokeByLabel('renew-revoked', 'compromised');

    expect(caught(() => value.renew(1_000, {}, ctx))).toBeInstanceOf(RevokedSensitiveValueError);
  });

  it('reports an environment restriction ahead of the renewal plan', () => {
    const { ctx } = probe();
    setEnvironmentInfo({ environment: 'production' });
    // No deadline, so the plan alone would refuse with 'no-expiration'.
    const value = new SensitiveString(CANARY, 'sensitive', 'renew-environment', {
      restrictions: RESTRICTED,
    });

    expect(caught(() => value.renew(1_000, {}, ctx))).toBeInstanceOf(EnvironmentRestrictedError);
  });

  it('reports the renewal plan ahead of the policy, which is never asked', () => {
    const { ctx, audit, policyCalls } = probe(() => true);
    const value = new SensitiveString(CANARY, 'sensitive', 'renew-plan', {
      ttl: 60_000,
      allowRenewal: false,
    });

    expect(caught(() => value.renew(1_000, {}, ctx))).toMatchObject({
      constructor: RenewalNotAllowedError,
      reason: 'policy',
    });
    expect(policyCalls).toEqual([]);
    expect(audit).not.toHaveBeenCalled();
  });

  it('asks the policy under renew ahead of the audit hook, and a refusal moves nothing', () => {
    const { ctx, audit, policyCalls } = probe((access) => access === 'renew');
    const value = new SensitiveString(CANARY, 'sensitive', 'renew-policy', RENEWABLE);
    const before = value.expiresAt?.getTime();

    expect(caught(() => value.renew(1_000, {}, ctx))).toMatchObject({
      message: 'policy refused renew',
    });
    expect(policyCalls).toEqual(['renew']);
    expect(audit).not.toHaveBeenCalled();
    expect(value.expiresAt?.getTime()).toBe(before);
    expect(value.renewalCount).toBe(0);
  });

  it('audits ahead of moving the deadline, and a throwing audit hook moves nothing', () => {
    const value = new SensitiveString(CANARY, 'sensitive', 'renew-audit', RENEWABLE);
    const before = value.expiresAt?.getTime();
    let seenDeadline: number | undefined;

    expect(
      caught(() =>
        value.renew(
          1_000,
          {},
          {
            name: 'gate-order',
            auditReveal: (seen, details) => {
              seenDeadline = (seen as SensitiveString).expiresAt?.getTime();
              expect(details).toMatchObject({ operation: 'renew' });
              throw new Error('audit sink down');
            },
          }
        )
      )
    ).toMatchObject({ message: 'audit sink down' });
    expect(seenDeadline).toBe(before);
    expect(value.expiresAt?.getTime()).toBe(before);
    expect(value.renewalCount).toBe(0);

    value.renew(1_000, {}, { name: 'gate-order' });
    expect(value.expiresAt?.getTime()).toBe((before ?? 0) + 1_000);
    expect(value.renewalCount).toBe(1);
  });
});
