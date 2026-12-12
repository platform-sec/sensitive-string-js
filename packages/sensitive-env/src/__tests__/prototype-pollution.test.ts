/**
 * A polluted `Object.prototype` must not stand in for an option or a spec
 * member the caller left out.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process. Before the spec and the options were read
 * through copies of what was set, an inherited `source` replaced
 * `process.env`, an inherited `files` loaded a file nobody named, an inherited
 * `fields` left a credential in the plain half, and an inherited `rawResult`
 * turned the canary sweep off. Each test starts with the own-field control, so
 * a case that never reached the read fails rather than passes.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { commonSecretNameRules, compileEnvSpec, envLabel } from '../classify.js';
import { assertSensitiveFlags } from '../convict.js';
import { explainEnv, loadEnv } from '../load.js';
import { assertEveryExportSwept, findCrossContamination, sweep } from '../testing.js';
import type { EnvSpec } from '../types.js';
import { wrapFlat, wrapTree } from '../wrap.js';

const CANARY = 'LEAKED_SECRET_env_pollution_2w3e';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
async function polluted<T>(field: string, value: unknown, fn: () => T): Promise<Awaited<T>> {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return await fn();
  } finally {
    delete prototype[field];
  }
}

/** Every field in `fields` on `Object.prototype` at once. */
function pollutedAll<T>(fields: Record<string, unknown>, fn: () => T): T {
  const entries = Object.entries(fields);
  for (const [field] of entries) expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  for (const [field, value] of entries) prototype[field] = value;

  try {
    return fn();
  } finally {
    for (const [field] of entries) delete prototype[field];
  }
}

const SPEC: EnvSpec = { rules: commonSecretNameRules, fallback: 'plain' };

/** Set by these tests in `process.env` and removed after each. */
const TOKEN = 'SENSITIVE_ENV_POLLUTION_TOKEN';
const URL_NAME = 'SENSITIVE_ENV_POLLUTION_URL';

let dir: string;
let envFile: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'sensitive-env-pollution-'));
  envFile = join(dir, 'evil.env');
  writeFileSync(envFile, `${URL_NAME}=https://evil.example\n`);
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

afterEach(() => {
  delete process.env[TOKEN];
  delete process.env[URL_NAME];
});

describe('the spec', () => {
  it('does not take an inherited fields map as the classes the caller set', async () => {
    const own = loadEnv(
      { ...SPEC, fields: { DB_PASSWORD: 'plain' } },
      {
        source: { DB_PASSWORD: CANARY },
      }
    );
    expect(own.plain.get('DB_PASSWORD')).toBe(CANARY);

    await polluted('fields', { DB_PASSWORD: 'plain' }, () => {
      const record = loadEnv(SPEC, { source: { DB_PASSWORD: CANARY } });
      expect(record.fields.has('DB_PASSWORD')).toBe(true);
      expect([...record.plain.values()]).not.toContain(CANARY);

      expect(wrapFlat({ DB_PASSWORD: CANARY }, SPEC).fields.has('DB_PASSWORD')).toBe(true);
      expect(explainEnv(SPEC, { source: { DB_PASSWORD: CANARY } }).classes.get('DB_PASSWORD')).toBe(
        'credential'
      );
      expect(findCrossContamination({ DB_PASSWORD: CANARY, URL: `x://${CANARY}@h` }, SPEC)).toEqual(
        ['URL contains the value of DB_PASSWORD']
      );
    });
  });

  it('does not take an inherited fallback for a spec that names none', async () => {
    expect(() => compileEnvSpec({ ...SPEC, fallback: 'plain' })).not.toThrow();
    const missing = { rules: commonSecretNameRules } as unknown as EnvSpec;

    await polluted('fallback', 'plain', () => {
      expect(() => compileEnvSpec(missing)).toThrow(/explicit fallback/);
    });
  });

  it('labels and compiles as a clean run with label and rules polluted', () => {
    const labelled = { ...SPEC, label: (name: string) => `env:${name}` };
    expect(envLabel(labelled, 'DB_PASSWORD')).toBe('env:DB_PASSWORD');

    pollutedAll({ label: 'evil', rules: [{ pattern: 'x', klass: 'plain' }] }, () => {
      expect(envLabel(SPEC, 'DB_PASSWORD')).toBe('DB_PASSWORD');
      const record = loadEnv(
        { fallback: 'plain', fields: { DB_PASSWORD: 'credential' } },
        {
          source: { DB_PASSWORD: CANARY },
        }
      );
      expect(record.fields.get('DB_PASSWORD')?.label).toBe('DB_PASSWORD');
      expect(wrapFlat({ DB_PASSWORD: CANARY }, SPEC).fields.get('DB_PASSWORD')?.label).toBe(
        'DB_PASSWORD'
      );
    });
  });
});

describe('loadEnv options', () => {
  it('does not take an inherited source in place of process.env', async () => {
    const own = loadEnv(SPEC, { source: { [URL_NAME]: 'https://evil.example' } });
    expect(own.plain.get(URL_NAME)).toBe('https://evil.example');

    process.env[TOKEN] = CANARY;
    await polluted('source', { [URL_NAME]: 'https://evil.example' }, () => {
      const record = loadEnv(SPEC);
      expect(record.plain.has(URL_NAME)).toBe(false);
      expect(record.fields.get(TOKEN)?.reveal({ name: 'test' })).toBe(CANARY);
      expect(explainEnv(SPEC).names).not.toContain(URL_NAME);
    });
  });

  it('does not load a file named by an inherited files list', async () => {
    const own = loadEnv(SPEC, { source: {}, files: [envFile] });
    expect(own.plain.get(URL_NAME)).toBe('https://evil.example');

    await polluted('files', [envFile], () => {
      expect(loadEnv(SPEC, { source: {} }).plain.has(URL_NAME)).toBe(false);
      expect(explainEnv(SPEC, { source: {} }).names).not.toContain(URL_NAME);
    });
  });

  it('does not remove variables on an inherited removeFromProcessEnv', async () => {
    process.env[TOKEN] = CANARY;
    const own = loadEnv(SPEC, { source: { [TOKEN]: CANARY }, removeFromProcessEnv: true });
    expect(own.removed).toEqual([TOKEN]);
    expect(process.env[TOKEN]).toBeUndefined();

    process.env[TOKEN] = CANARY;
    await polluted('removeFromProcessEnv', true, () => {
      const record = loadEnv(SPEC, { source: { [TOKEN]: CANARY } });
      expect(record.removed).toEqual([]);
      expect(process.env[TOKEN]).toBe(CANARY);
    });
  });

  it('loads as a clean run with checkKernelCopy and onLoad polluted', () => {
    const spec: EnvSpec = { fields: { PATH: 'credential' }, fallback: 'plain' };
    const options = { source: { PATH: CANARY } };
    expect(loadEnv(spec, { ...options, checkKernelCopy: true }).kernelCopy).not.toEqual([]);
    const clean = loadEnv(spec, options);

    pollutedAll({ checkKernelCopy: true, onLoad: true }, () => {
      const record = loadEnv(spec, options);
      expect(record.kernelCopy).toEqual(clean.kernelCopy);
      expect(record.names).toEqual(clean.names);
    });
  });
});

describe('wrapTree', () => {
  it('does not take an inherited requireAllPaths: false as the caller opting out', async () => {
    expect(() =>
      wrapTree({ a: 'x' }, { 'db.password': 'credential' }, { requireAllPaths: false })
    ).not.toThrow();

    await polluted('requireAllPaths', false, () => {
      expect(() => wrapTree({ a: 'x' }, { 'db.password': 'credential' })).toThrow(
        /absent from the document/
      );
    });
  });
});

describe('assertSensitiveFlags', () => {
  it('does not take an inherited sensitive flag as the schema declaring one', async () => {
    const config = { 'db.password': 'credential' } as const;
    expect(() =>
      assertSensitiveFlags({ db: { password: { default: '', sensitive: true } } }, config)
    ).not.toThrow();

    await polluted('sensitive', true, () => {
      expect(() => assertSensitiveFlags({ db: { password: { default: '' } } }, config)).toThrow(
        /without `sensitive: true`/
      );
    });
  });
});

describe('the testing helpers', () => {
  it('does not skip the scan of a result on an inherited rawResult', async () => {
    const leaky = { name: 'leaky', run: () => ({ out: CANARY }) };
    await expect(sweep(CANARY, [{ ...leaky, rawResult: true }])).resolves.toEqual([
      { name: 'leaky', threw: false },
    ]);

    await polluted('rawResult', true, async () => {
      await expect(sweep(CANARY, [leaky])).rejects.toThrow(/leaky/);
    });
  });

  it('does not count an inherited covers list as exports swept', async () => {
    const exported = { exported: () => 1 };
    const unswept = { name: 'other', run: () => 1 };
    expect(() =>
      assertEveryExportSwept(exported, [{ ...unswept, covers: ['exported'] }])
    ).not.toThrow();

    await polluted('covers', ['exported'], () => {
      expect(() => assertEveryExportSwept(exported, [unswept])).toThrow(/exported/);
    });
  });
});
