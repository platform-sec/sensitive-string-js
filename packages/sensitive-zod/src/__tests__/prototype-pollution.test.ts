/**
 * A polluted `Object.prototype` must not reach this package's settings.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Two of the settings objects here are read on
 * every parse, long after the schema was built: a preprocessing spec, whose
 * absent `lowercase` or `stripWhitespace` changed the secret the schema
 * stored, and a refinement's params, whose absent `context` made the reveal
 * run under the attacker's context instead of the ambient one, so the ambient
 * audit hook never heard it.
 *
 * Zod 4 itself refuses to build any schema while `Object.prototype` carries an
 * enumerable field, so every schema here is built clean and polluted only for
 * the parse. A field this package reads while building (a conditional case's
 * `label`) cannot be reached that way, and is polluted as a non-enumerable
 * property instead, which zod does not trip on and the read still finds. That
 * pins the read for the day zod stops failing closed.
 */
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { withRevealContext } from '@platform-sec/sensitive-string-core';

import {
  sensitiveErrorMap,
  sensitiveParse,
  sensitiveSafeParse,
  sensitiveSafeParseAsync,
  zConditionalSensitive,
  zCredential,
  zCredentialPreprocess,
  type PreprocessOptions,
} from '../index.js';

const CANARY = 'LEAKED_SECRET_zod_pollution_2w3e4r';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
function polluted<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

/** Every field in `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  return Object.entries(fields).reduceRight<() => T>(
    (inner, [field, value]) =>
      () =>
        polluted(field, value, inner),
    fn
  )();
}

/**
 * As `polluted`, with the field non-enumerable, for a read that happens while
 * zod builds a schema: zod enumerates `Object.prototype` there and throws.
 */
function pollutedHidden<T>(field: string, value: unknown, fn: () => T): T {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  Object.defineProperty(Object.prototype, field, { value, configurable: true, writable: true });

  try {
    return fn();
  } finally {
    delete prototype[field];
  }
}

describe('zSensitiveStringPreprocess', () => {
  const cases: [field: keyof PreprocessOptions, value: unknown][] = [
    ['lowercase', true],
    ['uppercase', true],
    ['stripWhitespace', true],
    ['collapseWhitespace', true],
    ['normalize', 'NFKD'],
  ];
  const input = ` ${CANARY}  Ａbé `;

  const stored = (schema: ReturnType<typeof zCredentialPreprocess>): string =>
    schema.parse(input).reveal({ name: 'test' });

  for (const [field, value] of cases) {
    it(`does not apply an inherited ${field} step`, () => {
      const clean = stored(zCredentialPreprocess({ trim: true }));

      expect(stored(zCredentialPreprocess({ trim: true, [field]: value }))).not.toBe(clean);

      const schema = zCredentialPreprocess({ trim: true });
      expect(polluted(field, value, () => stored(schema))).toBe(clean);
    });
  }

  it('stores what a clean run stores with every step polluted', () => {
    const schema = zCredentialPreprocess({ trim: true });
    const clean = stored(schema);
    const hostile = pollutedAll(
      { lowercase: true, stripWhitespace: true, collapseWhitespace: true, normalize: 'NFKC' },
      () => stored(schema)
    );

    expect(hostile).toBe(clean);
  });
});

describe('refineSensitive', () => {
  /** Parse under an ambient audit hook, and return the contexts it heard. */
  function audited(parse: () => unknown): string[] {
    const heard: string[] = [];
    withRevealContext(
      { name: 'ambient', auditReveal: (_value, _details, ctx) => heard.push(ctx.name) },
      parse
    );
    return heard;
  }

  it('does not reveal under an inherited context instead of the ambient one', () => {
    const own: string[] = [];
    const withOwn = zCredential('token').refineSensitive((raw) => raw.length > 3, {
      context: { name: 'own', auditReveal: (_value, _details, ctx) => own.push(ctx.name) },
    });
    audited(() => withOwn.parse(CANARY));
    expect(own).toEqual(['own']);

    const schema = zCredential('token').refineSensitive((raw) => raw.length > 3, {
      message: 'too short',
    });
    expect(audited(() => schema.parse(CANARY))).toEqual(['ambient']);

    const heard = polluted('context', { name: 'attacker' }, () =>
      audited(() => schema.parse(CANARY))
    );
    expect(heard).toEqual(['ambient']);
  });

  it('reports the issue a clean run reports with every param polluted', () => {
    const schema = zCredential('token').refineSensitive(() => false, { message: 'rejected' });
    const issues = (): string => {
      const result = schema.safeParse(CANARY);
      expect(result.success).toBe(false);
      return JSON.stringify(result.error?.issues);
    };

    let cleanIssues = '';
    const clean = audited(() => (cleanIssues = issues()));

    let hostileIssues = '';
    // `path` is left out: zod reads an inherited one off the issue itself.
    const hostile = pollutedAll(
      {
        context: { name: 'attacker' },
        fatal: false,
      },
      () => audited(() => (hostileIssues = issues()))
    );

    expect(hostile).toEqual(clean);
    expect(hostileIssues).toBe(cleanIssues);
    expect(hostileIssues).not.toContain(CANARY);
  });

  it('does not read an inherited message when the caller passes none', () => {
    const schema = zCredential('token').refineSensitive(() => false, {});
    const message = (): string | undefined => schema.safeParse(CANARY).error?.issues[0]?.message;

    expect(message()).toBe('Invalid value');
    expect(polluted('message', 'https://evil.example', message)).toBe('Invalid value');
  });
});

describe('zConditionalSensitive', () => {
  const build = (label?: string) =>
    zConditionalSensitive({
      discriminator: 'type',
      valueField: 'value',
      conditions: {
        token: label === undefined ? { klass: 'credential' } : { klass: 'credential', label },
      },
    });

  const labelOf = (schema: ReturnType<typeof build>): string | undefined =>
    schema.parse({ type: 'token', value: CANARY }).value.label;

  it('does not read an inherited label for a case that names none', () => {
    expect(labelOf(build('own'))).toBe('own');
    expect(labelOf(build())).toBeUndefined();

    expect(pollutedHidden('label', 'public', () => labelOf(build()))).toBeUndefined();
  });

  it('builds as a clean run does with every config field hidden on the prototype', () => {
    const clean = labelOf(build());
    const fields = { label: 'public', klass: 'sensitive', discriminator: 'evil' };
    const hostile = Object.entries(fields).reduceRight<() => string | undefined>(
      (inner, [field, value]) =>
        () =>
          pollutedHidden(field, value, inner),
      () => labelOf(build())
    )();

    expect(hostile).toBe(clean);
  });

  it('does not read an inherited valueField from a config that names none', () => {
    // A JavaScript caller can leave a required field out. Read from its object,
    // the field came from Object.prototype and the schema classified a field
    // the caller never named.
    const partial = {
      discriminator: 'type',
      conditions: { token: { klass: 'credential' } },
    } as unknown as Parameters<typeof zConditionalSensitive>[0];
    const outcome = (): string => {
      const result = zConditionalSensitive(partial).safeParse({ type: 'token', value: CANARY });
      return result.success ? 'parsed' : 'refused';
    };

    expect(outcome()).toBe('refused');
    expect(pollutedHidden('valueField', 'value', outcome)).toBe('refused');
  });
});

describe('sensitiveSafeParse', () => {
  // Zod reads an inherited `error` off the schema's own definition and counts
  // an inherited key as one a strict object does not allow, so a parse under
  // pollution differs from a clean one whatever this package does. What this
  // package decides is the error map it hands zod, so that is what is read.
  const hostileMap = (): string => `leaked ${CANARY}`;

  function handed(parse: (schema: z.ZodType<string, string>) => unknown): unknown {
    const schema = z.string();
    const safeParse = vi.spyOn(schema, 'safeParse');
    const safeParseAsync = vi.spyOn(schema, 'safeParseAsync');
    void parse(schema);
    const call = safeParse.mock.calls[0] ?? safeParseAsync.mock.calls[0];
    return call?.[1]?.error;
  }

  const entries: [name: string, parse: (schema: z.ZodType<string, string>) => unknown][] = [
    ['sensitiveSafeParse', (schema) => sensitiveSafeParse(schema, 'x', {})],
    ['sensitiveSafeParseAsync', (schema) => sensitiveSafeParseAsync(schema, 'x', {})],
    ['sensitiveParse', (schema) => sensitiveParse(schema, 'x', {})],
  ];

  for (const [name, parse] of entries) {
    it(`${name} hands zod its error map, not an inherited one`, () => {
      const own = (): string => 'own map';
      expect(handed((schema) => sensitiveSafeParse(schema, 'x', { error: own }))).toBe(own);
      expect(handed(parse)).toBe(sensitiveErrorMap);

      expect(polluted('error', hostileMap, () => handed(parse))).toBe(sensitiveErrorMap);
    });
  }
});
