import * as util from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
// The function Vitest's worker runs on a failure before the reporter sees it:
// it computes the diff and renders `expected` and `actual`. `vitest/browser`
// re-exports it but refuses to load outside Browser Mode, so it is imported
// from the package Vitest itself takes it from.
import { processError } from '@vitest/utils/error';
import { SensitiveString, registerPolicy } from '@platform-sec/sensitive-string-core';
import type { SensitivityClass } from '@platform-sec/sensitive-string-core';
import {
  LeakageDetectedError,
  createExpiredSecret,
  createExpiringSecret,
  createMockAuditLog,
  createSensitiveSerializer,
  createTestSecret,
  expectNotLeaked,
  expectRedacted,
  findRawValue,
  mockRevealContext,
  sensitiveSerializer,
  setupSensitiveMatchers,
} from '../index.js';
import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';
import '../vitest.js';

/**
 * What a failing helper prints, checked for the secret it guards.
 *
 * A CI log is kept and widely read, so a leak check whose own failure prints
 * the value has moved the leak rather than caught it. Every case below makes a
 * helper fail (or pass) on purpose and searches what Vitest would print: the
 * message, the stack, the diff and the `expected` and `actual` it renders, as
 * `processError` prepares them for the reporter, plus `util.inspect` of the
 * thrown error for a runner that prints it whole.
 *
 * The canary has a space, a slash and characters whose base64 differs from its
 * base64url, so each encoding below is a distinct string to look for.
 */
const CANARY = 'FAILMSG canary/9d2e?>~ok';

/** A value that needs JSON escaping, so its escaped form differs from it. */
const JSON_CANARY = 'FAILJSON "quoted" \\ canary 3b9c';

/** A value whose end repeats its start, so two occurrences can overlap. */
const OVERLAP_CANARY = 'OVERLAP_7f2a_middle_part_OVERLAP_7f2a';

setupSensitiveMatchers(expect);

/** Every form of a raw value a failure message must not contain. */
function forms(raw: string): Record<string, string> {
  const bytes = Buffer.from(raw, 'utf8');

  return {
    raw,
    'first 8 characters': raw.slice(0, 8),
    base64: bytes.toString('base64').replace(/=+$/, ''),
    base64url: bytes.toString('base64url'),
    hex: bytes.toString('hex'),
    'upper-case hex': bytes.toString('hex').toUpperCase(),
    'percent-encoded': encodeURIComponent(raw),
    'JSON-escaped': JSON.stringify(raw).slice(1, -1),
    // The value two bytes into a `Basic` header's `u:value`: the characters
    // that encode the value's bytes alone.
    'base64 at another alignment': Buffer.from(`u:${raw}`)
      .toString('base64')
      .slice(3, 3 + Math.floor(((raw.length - 1) * 4) / 3)),
  };
}

/**
 * Assert no form of the value is in the text.
 *
 * A boolean per form rather than `not.toContain`, whose own failure would print
 * the whole text, canary included.
 */
function expectNoTrace(text: string, raw: string): void {
  for (const [name, form] of Object.entries(forms(raw))) {
    expect(text.includes(form), `the ${name} form of the value was printed`).toBe(false);
  }
}

/** Everything a reporter can print for a thrown error. */
function printed(error: unknown): string {
  const inspected = util.inspect(error, { depth: 20 });
  let processed: unknown;

  try {
    processed = processError(error);
  } catch (rendering) {
    // Rendering the diff runs every asymmetric matcher in it again, against
    // Vitest's copy of the expected side, and a matcher can throw there. What
    // the reporter would print is then that error.
    processed = { rendering: util.inspect(rendering, { depth: 20 }) };
  }

  return [inspected, util.inspect(processed, { depth: 20 }), JSON.stringify(processed)].join('\n');
}

/** Run an assertion that must fail, and return everything its failure prints. */
function failureOf(run: () => unknown): string {
  let outcome: unknown;

  try {
    outcome = run();
  } catch (error) {
    return printed(error);
  }

  throw new Error(`the assertion was expected to fail, and returned ${typeof outcome}`);
}

function secretOf<C extends SensitivityClass>(raw: string, klass: C): SensitiveString<C> {
  return createTestSecret(klass, 'api_key', { value: raw });
}

/** Output that holds the value, each in a way the report window has to mask. */
function hostileTargets(raw: string): Record<string, unknown> {
  const bytes = Buffer.from(raw, 'utf8');

  return {
    'a second copy the window cuts off': `head ${raw}${'.'.repeat(50)}${raw} tail`,
    'a truncated copy before the raw one': `${raw.slice(0, 16)}... then ${raw}`,
    'a base64 copy beside it': `${raw} ${bytes.toString('base64')}`,
    'a base64url copy beside it': `${raw} ${bytes.toString('base64url')}`,
    'a hex copy beside it': `${raw} ${bytes.toString('hex')}`,
    'an upper-case hex copy beside it': `${raw} ${bytes.toString('hex').toUpperCase()}`,
    'a percent-encoded copy beside it': `${raw}&q=${encodeURIComponent(raw)}`,
    'a JSON-escaped copy beside it': `${raw} ${JSON.stringify({ raw })}`,
    'a base64 copy at another alignment': `${raw} Basic ${Buffer.from(`u:${raw}`).toString('base64')}`,
    'the value as an object key': { cache: { [raw]: 'hit' } },
    'a part of the value in a key above it': { [`k ${raw.slice(0, 12)}`]: { token: raw } },
  };
}

/** Every helper that reports where a value was found. */
const LEAK_REPORTERS: Record<
  string,
  (target: unknown, secret: SensitiveString<'credential'>) => unknown
> = {
  'expect().not.toContainSensitive': (target, secret) =>
    expect(target).not.toContainSensitive(secret),
  expectNotLeaked: (target, secret) => expectNotLeaked(secret, target),
  expectRedacted: (target, secret) => expectRedacted(target as object, secret),
};

describe('what a failing helper prints', () => {
  beforeEach(() => {
    resetPolicies();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetPolicies();
  });

  describe('a leak report never prints the value it found', () => {
    for (const [reporter, report] of Object.entries(LEAK_REPORTERS)) {
      for (const raw of [CANARY, JSON_CANARY]) {
        for (const [shape, target] of Object.entries(hostileTargets(raw))) {
          it(`${reporter}, ${shape}, for ${JSON.stringify(raw.slice(0, 8))}...`, () => {
            const output = failureOf(() => report(target, secretOf(raw, 'credential')));

            expectNoTrace(output, raw);
          });
        }
      }
    }

    it('masks the tail of an occurrence that overlaps the one reported', () => {
      const secret = secretOf(OVERLAP_CANARY, 'credential');
      // Two copies sharing the repeated part: the second begins inside the first.
      const target = `${OVERLAP_CANARY}${OVERLAP_CANARY.slice('OVERLAP_7f2a'.length)}`;

      for (const report of Object.values(LEAK_REPORTERS)) {
        const output = failureOf(() => report(target, secret));

        expectNoTrace(output, OVERLAP_CANARY);
        expect(output).not.toContain('_middle_part_');
      }
    });

    it('masks the whole of a value too short to have fragments when the window cuts it', () => {
      const pin = '4821';
      // The second copy starts two characters before the window's end.
      const target = `${pin}${'.'.repeat(58)}${pin}${'.'.repeat(10)}`;

      for (const report of Object.values(LEAK_REPORTERS)) {
        const output = failureOf(() => report(target, secretOf(pin, 'credential')));

        expectNoTrace(output, pin);
        expect(output).not.toContain('.48');
      }
    });

    it('masks the overlapping tail of a value too short to have fragments', () => {
      // A second copy starts inside the first; the window is the whole text.
      expect(findRawValue('xyxyxy', 'xyxy')?.context).toBe('[LEAKED VALUE]');
      expect(findRawValue('[xyxyxy]', 'xyxy')?.context).toBe('[[LEAKED VALUE]]');
    });

    it('still says where the value was and what surrounded it', () => {
      const secret = secretOf(CANARY, 'credential');
      const location = findRawValue(
        { headers: { authorization: `Bearer ${CANARY} (v2)` } },
        CANARY
      );

      expect(location?.path).toBe('.headers.authorization');
      expect(location?.context).toBe('Bearer [LEAKED VALUE] (v2)');
      expect(location?.offset).toBe('Bearer '.length);

      const output = failureOf(() =>
        expectNotLeaked(secret, { headers: { authorization: `Bearer ${CANARY} (v2)` } })
      );
      expect(output).toContain('[0].headers.authorization');
      expect(output).toContain('Bearer [LEAKED VALUE] (v2)');
      expect(output).toContain('offset 7');
    });

    it('names the encoding of a copy it masks', () => {
      const base64 = Buffer.from(CANARY).toString('base64');
      const location = findRawValue(`${CANARY} ${base64}`, CANARY);

      expect(location?.context).toBe('[LEAKED VALUE] [LEAKED VALUE as base64]');
    });

    it('masks a value used as an object key and keeps the rest of the path', () => {
      const location = findRawValue({ cache: { [CANARY]: 'hit' } }, CANARY);

      expect(location?.path).toBe('.cache["[LEAKED VALUE]"] (key)');
      expect(location).toBeInstanceOf(Object);
    });

    it('keeps the fields of a LeakageDetectedError clean too', () => {
      try {
        expectNotLeaked(secretOf(CANARY, 'credential'), { [CANARY]: `x ${CANARY}` });
        expect.unreachable('should have thrown');
      } catch (error) {
        const thrown = error as LeakageDetectedError;

        expectNoTrace(`${thrown.path}\n${thrown.context}\n${thrown.message}`, CANARY);
      }
    });
  });

  describe('a missing redaction never prints the value', () => {
    const bytes = Buffer.from(CANARY, 'utf8');
    const outputs: Record<string, string> = {
      'a truncated copy': `token=${CANARY.slice(0, 20)}...`,
      'a base64 copy': `token=${bytes.toString('base64')}`,
      'a hex copy': `token=${bytes.toString('hex')}`,
      'a percent-encoded copy': `token=${encodeURIComponent(CANARY)}`,
    };

    for (const [shape, output] of Object.entries(outputs)) {
      it(`expectRedacted, ${shape} and no placeholder`, () => {
        const printedFailure = failureOf(() =>
          expectRedacted(output, secretOf(CANARY, 'credential'))
        );

        expect(printedFailure).toContain('Expected a redaction placeholder');
        expectNoTrace(printedFailure, CANARY);
      });
    }
  });

  describe('a policy that renders the value in its redaction', () => {
    beforeEach(() => {
      registerPolicy(
        { name: 'sensitive', redact: (value) => `value was ${value}` },
        { overwrite: true, skipRedactValidation: true }
      );
    });

    it('expectRedacted does not print the rendering it expected', () => {
      const output = failureOf(() => expectRedacted('nothing here', secretOf(CANARY, 'sensitive')));

      expect(output).toContain('Expected: "value was [LEAKED VALUE]"');
      expectNoTrace(output, CANARY);
    });

    it('toRevealAs does not print the rendering of what it got', () => {
      const output = failureOf(() => expect(secretOf(CANARY, 'sensitive')).toRevealAs('x'));

      expect(output).toContain('value was [LEAKED VALUE]');
      expectNoTrace(output, CANARY);
    });
  });

  describe('toRevealAs', () => {
    it('does not print the value when .not finds it equal', () => {
      const output = failureOf(() => expect(secretOf(CANARY, 'credential')).not.toRevealAs(CANARY));

      expectNoTrace(output, CANARY);
      expect(output).toContain(`${CANARY.length} characters`);
    });

    it('does not print an expected value that is the secret with a typo', () => {
      const output = failureOf(() =>
        expect(secretOf(`${CANARY}!`, 'credential')).toRevealAs(CANARY)
      );

      expectNoTrace(output, CANARY);
      expect(output).toContain(`${CANARY.length} characters`);
      expect(output).toContain(`${CANARY.length + 1} characters`);
      expect(output).toContain(`first differs at index ${CANARY.length}`);
    });

    it('prints an expected value passed asymmetrically, which Vitest renders (documented limit)', () => {
      // Vitest renders an asymmetric matcher in a diff as `name<sample>`, with
      // the sample formatted by Vitest itself. The matcher cannot reach that
      // rendering, so the argument a test passes is printed as written. Pinned
      // so a change in Vitest that stops doing it is noticed, and documented
      // on `toRevealAs`.
      const output = failureOf(() =>
        expect({ token: secretOf(CANARY, 'credential'), id: 1 }).toEqual({
          token: expect.toRevealAs(CANARY),
          id: 2,
        })
      );

      expect(output).toContain(CANARY);
    });
  });

  describe('the other matchers', () => {
    it('print no form of the value when they fail', () => {
      const secret = secretOf(CANARY, 'credential');
      const failures = [
        () => expect(CANARY).toBeSensitiveString(),
        () => expect(secret).not.toBeSensitiveString(),
        () => expect(secret).toHaveSensitivityClass('sensitive'),
        () => expect(CANARY).toHaveSensitivityClass('credential'),
        () => expect(secret).toHaveLabel('other'),
        () => expect(secret).toBeExpired(),
        () => expect(createExpiredSecret('credential', 'otp', { value: CANARY })).not.toBeExpired(),
        () => expect(`nothing to see`).toContainSensitive(secret),
        () => expect(createExpiredSecret('credential', 'otp', { value: CANARY })).toRevealAs('x'),
      ];

      for (const failure of failures) {
        expectNoTrace(failureOf(failure), CANARY);
      }
    });

    it('print no form of the value asymmetrically', () => {
      const secret = secretOf(CANARY, 'credential');
      const output = failureOf(() =>
        expect({ token: secret, leaked: CANARY.length }).toEqual({
          token: expect.toBeSensitiveString(),
          leaked: expect.toContainSensitive(secret),
        })
      );

      expectNoTrace(output, CANARY);
    });
  });

  describe('a value the check cannot read', () => {
    it('reports UnreadableSecretError without the value', () => {
      const foreign = new SensitiveString(CANARY, 'credential', 'otp', { ttl: 0 });

      expectNoTrace(
        failureOf(() => expectNotLeaked(foreign, 'x')),
        CANARY
      );
      expectNoTrace(
        failureOf(() => expectRedacted('x', foreign)),
        CANARY
      );
      expectNoTrace(
        failureOf(() => expect('x').not.toContainSensitive(foreign)),
        CANARY
      );
    });
  });

  describe('createTestSecret', () => {
    it('prints no form of a value it was given when construction fails', () => {
      const attempts = [
        () => createTestSecret('credential', 'a'.repeat(300), { value: CANARY }),
        () => createTestSecret('no-such-class' as 'credential', 'api_key', { value: CANARY }),
        () => createTestSecret('credential', 'api_key', { value: CANARY, ttl: -1 }),
        () => createTestSecret('credential', 'api_key', { value: CANARY, maxReveals: -1 }),
        () =>
          createTestSecret('credential', 'api_key', {
            value: CANARY,
            destinations: { hosts: ['https://example.com/path'] },
          }),
        () => createExpiringSecret('credential', 'api_key', Number.NaN, { value: CANARY }),
      ];
      let failed = 0;

      for (const attempt of attempts) {
        try {
          attempt();
        } catch (error) {
          failed += 1;
          expectNoTrace(printed(error), CANARY);
        }
      }

      expect(failed).toBeGreaterThan(0);
    });
  });

  describe('the mocks', () => {
    it('print no form of the value in a failing assertion on their calls', () => {
      const ctx = mockRevealContext('handler', { fn: vi.fn });
      const audit = createMockAuditLog();
      const secret = secretOf(CANARY, 'credential');

      secret.reveal(ctx);
      secret.reveal(ctx);
      secret.reveal(audit.context);

      expectNoTrace(
        failureOf(() => expect(ctx.calls).toEqual([])),
        CANARY
      );
      expectNoTrace(
        failureOf(() => expect(ctx.auditReveal).toHaveBeenCalledWith('x')),
        CANARY
      );
      expectNoTrace(
        failureOf(() => expect(ctx.auditReveal).not.toHaveBeenCalled()),
        CANARY
      );
      expectNoTrace(
        failureOf(() => expect(audit.entries).toEqual([])),
        CANARY
      );
    });
  });

  describe('the snapshot serializer', () => {
    it('prints no form of the value when it refuses a value', () => {
      for (const serializer of [
        sensitiveSerializer,
        createSensitiveSerializer({ showLength: true }),
      ]) {
        expectNoTrace(
          failureOf(() => serializer.serialize(CANARY)),
          CANARY
        );
      }
    });
  });

  describe('a passing helper prints nothing', () => {
    it('writes no form of the value to the console', () => {
      const writes: string[] = [];
      for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
        vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
          writes.push(util.format(...args));
        });
      }
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
        writes.push(String(chunk));
        return true;
      });
      vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
        writes.push(String(chunk));
        return true;
      });

      const secret = secretOf(CANARY, 'credential');
      const ctx = mockRevealContext('handler', { fn: vi.fn });

      expectNotLeaked(secret, { token: secret }, 'clean');
      expectRedacted({ token: secret }, secret);
      expect(secret).toBeSensitiveString();
      expect(secret).toHaveSensitivityClass('credential');
      expect(secret).toHaveLabel('api_key');
      expect(secret).toRevealAs(CANARY);
      expect(secret).not.toBeExpired();
      expect(`x ${CANARY}`).toContainSensitive(secret);
      expect('clean').not.toContainSensitive(secret);
      sensitiveSerializer.serialize(secret);
      secret.reveal(ctx);
      createMockAuditLog().context.auditReveal?.(secret, { operation: 'reveal' }, { name: 'x' });

      vi.restoreAllMocks();
      expectNoTrace(writes.join('\n'), CANARY);
    });
  });
});
