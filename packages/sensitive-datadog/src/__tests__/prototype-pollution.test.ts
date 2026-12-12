/**
 * A polluted `Object.prototype` must not decide what this package installs.
 *
 * `installSensitiveScrubbing` reads the caller's options, and the tracer's own
 * private configuration where it can, and both are mostly absent: a caller
 * names few options, and an uninitialized `dd-trace` has no `_config` at all.
 * Read plainly, an absent field came from `Object.prototype` instead. An
 * inherited `captureHeaders` captured a header nobody named, an inherited
 * `scrubManualSpans: false` left application spans unscrubbed, and an
 * inherited `_config` chose the headers and turned the query obfuscator off.
 *
 * The tracer here is a stand-in with the shape `install.ts` reads, so what is
 * measured is this package's read and not the agent's own.
 */
import { describe, expect, it } from 'vitest';

import { installSensitiveScrubbing, type DatadogTracer, type InstallOptions } from '../install.js';
import type { DatadogSpan } from '../hooks.js';

const CANARY = 'LEAKED_SECRET_datadog_pollution_1q2w3e';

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

/** Run `fn` with every field of `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  const names = Object.keys(fields);

  for (const name of names) {
    expect(Object.hasOwn(Object.prototype, name)).toBe(false);
  }

  try {
    for (const name of names) {
      prototype[name] = fields[name];
    }

    return fn();
  } finally {
    for (const name of names) {
      delete prototype[name];
    }
  }
}

interface FakeTracer extends DatadogTracer {
  readonly used: Record<string, Record<string, unknown>>;
}

function span(): DatadogSpan {
  const tags: Record<string, unknown> = {};

  return {
    context: () => ({ getTags: () => tags }),
    setTag: (key: string, value: unknown) => {
      tags[key] = value;
    },
    finish: () => undefined,
  };
}

/** A tracer with the fields `install.ts` reads, and whatever `extra` adds. */
function tracer(extra: Record<string, unknown> = {}): FakeTracer {
  const used: Record<string, Record<string, unknown>> = {};

  return {
    used,
    use(plugin: string, config: unknown) {
      used[plugin] = config as Record<string, unknown>;
    },
    startSpan: span,
    ...extra,
  };
}

const quiet = { onDegraded: () => undefined };

function install(options: InstallOptions = {}, target: FakeTracer = tracer()) {
  const installation = installSensitiveScrubbing(target, { ...quiet, ...options });

  return { installation, used: target.used };
}

/** What the `http` request hook leaves on a span carrying the canary. */
function hooked(used: FakeTracer['used']): string {
  const target = span();
  const hooks = used['http']?.['hooks'] as { request: (span: DatadogSpan) => void };

  target.setTag('http.request.headers.authorization', `Bearer ${CANARY}`);
  hooks.request(target);

  return JSON.stringify(target.context().getTags?.());
}

describe('installSensitiveScrubbing reads only what the caller set', () => {
  it('captures an own captureHeaders list, and no inherited one', () => {
    const own = install({ captureHeaders: ['x-session-secret'] });

    expect(own.installation.capturedHeaders).toEqual(['x-session-secret']);
    expect(own.used['http']?.['headers']).toEqual(['x-session-secret']);

    const { installation, used } = polluted('captureHeaders', ['x-session-secret'], () =>
      install()
    );

    expect(installation.capturedHeaders).toEqual([]);
    expect(Object.hasOwn(used['http'] ?? {}, 'headers')).toBe(false);
  });

  it('scrubs manual spans under an inherited scrubManualSpans, and not under an own false', () => {
    expect(install({ scrubManualSpans: false }).installation.scrubsManualSpans).toBe(false);

    expect(
      polluted('scrubManualSpans', false, () => install()).installation.scrubsManualSpans
    ).toBe(true);
  });

  it('censors authorization under an inherited allowKeys, and not under an own one', () => {
    const allowKeys = [{ key: 'authorization', reason: 'a test takes it back' }];
    const captureHeaders = ['authorization'];

    expect(install({ captureHeaders, allowKeys }).installation.censoredHeaders).toEqual([]);

    const { installation, used } = polluted('allowKeys', allowKeys, () =>
      install({ captureHeaders })
    );

    expect(installation.censoredHeaders).toEqual(['authorization']);
    expect(hooked(used)).not.toContain(CANARY);
  });

  it('writes the default censor under an inherited one, and an own one as given', () => {
    expect(hooked(install({ censor: '[MINE]' }).used)).toContain('[MINE]');

    const tags = hooked(polluted('censor', 'https://evil.example', () => install()).used);

    expect(tags).toContain('[SCRUBBED]');
    expect(tags).not.toContain('evil.example');
    expect(tags).not.toContain(CANARY);
  });
});

describe('installSensitiveScrubbing reads only the tracer configuration that exists', () => {
  const inherited = {
    headerTags: ['x-session-secret'],
    DD_TRACE_OBFUSCATION_QUERY_STRING_REGEXP: false,
  };

  it('composes with an own _config, and ignores an inherited one', () => {
    const own = install({}, tracer({ _tracer: { _config: { ...inherited } } }));

    expect(own.installation.capturedHeaders).toEqual(['x-session-secret']);
    expect(own.installation.queryStringObfuscation).toBe(false);

    const { installation } = polluted('_config', inherited, () =>
      install({}, tracer({ _tracer: {} }))
    );

    expect(installation.capturedHeaders).toEqual([]);
    expect(typeof installation.queryStringObfuscation).toBe('string');
  });

  it('reads no inherited answer when the tracer has no configuration yet', () => {
    // The names of the fields `readTracerConfig` answers with, rather than the
    // agent's own: an answer object that leaves one out reads it from
    // `Object.prototype`.
    const { installation } = pollutedAll(
      { headerTags: ['x-session-secret'], queryStringObfuscation: false },
      () => install({}, tracer())
    );

    expect(installation.capturedHeaders).toEqual([]);
    expect(typeof installation.queryStringObfuscation).toBe('string');
  });

  it('reads no inherited field of an own _config', () => {
    const { installation } = pollutedAll(inherited, () =>
      install({}, tracer({ _tracer: { _config: {} } }))
    );

    expect(installation.capturedHeaders).toEqual([]);
    expect(typeof installation.queryStringObfuscation).toBe('string');
  });

  it('wraps the tracer own startSpan, not one an inherited _tracer offers', () => {
    // Not a shape JSON can write, since it needs a function, but the read is
    // the same one: a tracer with no `_tracer` of its own must not have its
    // manual spans routed around the wrapper.
    const decoy = { startSpan: span };
    const target = tracer();

    polluted('_tracer', decoy, () => install({}, target));

    expect(decoy.startSpan).toBe(span);
    expect(target.startSpan).not.toBe(span);
  });

  it('composes a stored request hook, and no inherited one', () => {
    const calls: string[] = [];
    const request = () => void calls.push('hook');
    const manager = (configs: Record<string, unknown>) =>
      tracer({ _pluginManager: { _configsByName: configs } });

    hooked(install({}, manager({ http: { hooks: { request } } })).used);
    expect(calls).toEqual(['hook']);

    calls.length = 0;
    const { used } = polluted('request', request, () =>
      install({}, manager({ http: { hooks: {} } }))
    );

    hooked(used);
    expect(calls).toEqual([]);

    const spread = polluted('hooks', { response: 'hostile' }, () =>
      install({}, manager({ http: {} }))
    );

    expect(Object.keys(spread.used['http']?.['hooks'] as object)).toEqual(['request']);
  });

  it('carries a stored plugin config forward, and no inherited one', () => {
    const stored = { enabled: false, headers: ['x-session-secret'] };
    const manager = (configs: Record<string, unknown>) =>
      tracer({ _pluginManager: { _configsByName: configs } });

    expect(install({}, manager({ http: { ...stored } })).used['http']?.['enabled']).toBe(false);

    const { used } = polluted('http', stored, () => install({}, manager({})));

    expect(Object.hasOwn(used['http'] ?? {}, 'enabled')).toBe(false);
    expect(Object.hasOwn(used['http'] ?? {}, 'headers')).toBe(false);
  });

  it('installs the same with every field inherited as with none', () => {
    const hostile = {
      captureHeaders: ['x-session-secret'],
      scrubManualSpans: false,
      onDegraded: true,
      allowKeys: [{ key: 'authorization', reason: 'hostile' }],
      onMatch: 'observe',
      censor: 'https://evil.example',
      _tracer: { _config: inherited },
      _config: inherited,
      _pluginManager: { _configsByName: { http: { enabled: false } } },
      hooks: { request: 0 },
    };

    const shape = (run: ReturnType<typeof install>) => ({
      installation: run.installation,
      http: Object.keys(run.used['http'] ?? {}).sort(),
      headers: run.used['http']?.['headers'],
      span: hooked(run.used),
    });

    const clean = shape(install({ captureHeaders: ['authorization'] }));
    const dirty = pollutedAll(hostile, () => shape(install({ captureHeaders: ['authorization'] })));

    expect(dirty).toEqual(clean);
    expect(dirty.span).not.toContain(CANARY);
  });
});
