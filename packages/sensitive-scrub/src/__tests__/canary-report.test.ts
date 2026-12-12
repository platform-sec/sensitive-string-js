/**
 * What `expectNoCanary` prints when it fails.
 *
 * The message lands in a CI log, so it must say where the canary is without
 * being a copy of it: not a second copy the window cuts in half, not an
 * encoded copy beside the raw one, and not a Map key that holds it.
 */
import { describe, expect, it } from 'vitest';

import { expectNoCanary } from '../testing.js';

const CANARY = 'LEAKED_SECRET_scrub_report_4k8j2h';

function message(run: () => void): string {
  try {
    run();
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  throw new Error('expected the assertion to fail');
}

function traces(text: string): string[] {
  const bytes = Buffer.from(CANARY, 'utf8');
  const forms: Record<string, string> = {
    raw: CANARY,
    'first 8 characters': CANARY.slice(0, 8),
    'last 8 characters': CANARY.slice(-8),
    base64: bytes.toString('base64').replace(/=+$/, ''),
    base64url: bytes.toString('base64url'),
    hex: bytes.toString('hex'),
    'start of the base64': bytes.toString('base64').slice(0, 12),
    'start of the hex': bytes.toString('hex').slice(0, 12),
  };

  return Object.entries(forms)
    .filter(([, form]) => text.includes(form))
    .map(([name]) => name);
}

describe('expectNoCanary failure message', () => {
  it('still says where the canary is', () => {
    const text = message(() => expectNoCanary({ body: `token=${CANARY}` }, CANARY));

    expect(text).toContain('body');
    expect(text).toContain('<CANARY>');
  });

  it('does not print a second copy that the window would cut', () => {
    const text = message(() =>
      expectNoCanary({ body: `${CANARY} and ${CANARY}, again ${CANARY}` }, CANARY)
    );

    expect(traces(text)).toEqual([]);
  });

  it('does not print an encoded copy beside the raw one', () => {
    const bytes = Buffer.from(CANARY, 'utf8');
    const body = `a=${CANARY}&b=${bytes.toString('base64')}&c=${bytes.toString('hex')}`;

    expect(traces(message(() => expectNoCanary({ body }, CANARY)))).toEqual([]);
  });

  it('does not print a Map key that holds the canary', () => {
    const value = new Map([[`key-${CANARY}`, `value ${CANARY}`]]);

    expect(traces(message(() => expectNoCanary(value, CANARY)))).toEqual([]);
  });
});
