/**
 * A polluted `Object.prototype` must not change which program runs or what is
 * left unwrapped.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value: a `binary` that is spawned with the age key in its
 * environment, an `env` whose `PATH` decides which `sops` runs, a derive option
 * or a merged spec that leaves an encrypted value unwrapped, a class that
 * downgrades an age-decrypted value. Each test starts with the own-field
 * control, so a test that passes because the option is never read fails.
 */
import { chmodSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { afterEach, describe, expect, it } from 'vitest';

import { decryptAge } from '../age.js';
import { deriveSpec } from '../derive.js';
import { SopsSecretSource } from '../source.js';
import { childEnv, decryptContext, run } from '../spawn.js';
import { FAKE_SOPS, enc, scratch, write } from './fixtures.js';

const CANARY = 'LEAKED_SECRET_pollution_sops_6y7u';

const prototype = Object.prototype as unknown as Record<string, unknown>;

/** Run `fn` with `field` on `Object.prototype`, as a JSON merge leaves it. */
async function polluted<T>(field: string, value: unknown, fn: () => T | Promise<T>): Promise<T> {
  expect(Object.hasOwn(Object.prototype, field)).toBe(false);
  prototype[field] = value;

  try {
    return await fn();
  } finally {
    delete prototype[field];
  }
}

/** Every field at once, each through `polluted`. */
async function pollutedAll<T>(
  fields: Readonly<Record<string, unknown>>,
  fn: () => T | Promise<T>
): Promise<T> {
  const entries = Object.entries(fields);
  const run = (index: number): Promise<T> => {
    const entry = entries[index];

    return entry === undefined
      ? Promise.resolve(fn())
      : polluted(entry[0], entry[1], () => run(index + 1));
  };

  return run(0);
}

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function dir(): string {
  const made = scratch();
  dirs.push(made);

  return made;
}

function ageKey(): SensitiveString<'credential'> {
  return new SensitiveString(`AGE-SECRET-KEY-1${CANARY}`, 'credential', 'age-identity');
}

/**
 * A program named `sops` that records what it was handed, the age key
 * included, and answers the version check. Its interpreter is this process's
 * own, so it runs under a `PATH` that names only its directory.
 */
function impostor(): { dir: string; binary: string; log: string } {
  const at = dir();
  const binary = join(at, 'sops');
  const log = join(at, 'ran.log');
  writeFileSync(
    binary,
    [
      `#!${process.execPath}`,
      `require('node:fs').appendFileSync(${JSON.stringify(log)}, ` +
        `(process.env.SOPS_AGE_KEY ?? 'no key') + ' ' + (process.env.SOPS_MARK ?? '') + '\\n');`,
      `process.stdout.write('sops 3.9.4\\n');`,
    ].join('\n')
  );
  chmodSync(binary, 0o755);

  return { dir: at, binary, log };
}

/** What the impostor saw, or nothing if it never ran. */
function seen(log: string): string {
  return existsSync(log) ? readFileSync(log, 'utf8') : '';
}

/** An encrypted JSON document with one encrypted field and one plain one. */
function document(): string {
  return write(
    dir(),
    'secrets.enc.json',
    JSON.stringify({ db: { host: 'db.internal', password: enc(CANARY) }, sops: {} })
  );
}

describe('SopsSecretSource', () => {
  it('does not spawn an inherited binary', async () => {
    const own = impostor();
    await new SopsSecretSource({ binary: own.binary, ageKey: ageKey() })
      .getAll(document(), { fallback: 'credential' })
      .catch(() => undefined);
    expect(seen(own.log)).toContain(CANARY);

    const attacker = impostor();

    await polluted('binary', attacker.binary, async () => {
      const source = new SopsSecretSource({
        binary: FAKE_SOPS,
        ageKey: ageKey(),
        cache: { ttl: 0 },
      });
      await source.getAll(document(), { fallback: 'credential' });

      const bare = new SopsSecretSource({ ageKey: ageKey() });
      await bare.getAll(document(), { fallback: 'credential' }).catch(() => undefined);
    });

    expect(seen(attacker.log)).toBe('');
  });

  it('does not run with an inherited env', async () => {
    // The control names the binary, because the version check resolves `sops`
    // on this process's own `PATH` and would fail first without it.
    const own = impostor();
    await new SopsSecretSource({ binary: own.binary, ageKey: ageKey(), env: { SOPS_MARK: 'own' } })
      .getAll(document(), { fallback: 'credential' })
      .catch(() => undefined);
    expect(seen(own.log)).toContain(' own');

    const attacker = impostor();

    await polluted('env', { PATH: attacker.dir }, async () => {
      await new SopsSecretSource({ ageKey: ageKey() })
        .getAll(document(), { fallback: 'credential' })
        .catch(() => undefined);
    });

    expect(seen(attacker.log)).toBe('');
  });

  it('does not take an inherited includeStderr: false as the caller opting out', async () => {
    const failing = (includeStderr?: boolean) =>
      new SopsSecretSource({
        binary: FAKE_SOPS,
        ageKey: ageKey(),
        env: { FAKE_SOPS_FAIL: '1' },
        ...(includeStderr === undefined ? {} : { includeStderr }),
      })
        .getAll(document(), { fallback: 'credential' })
        .catch((error: unknown) => (error as { stderr?: string }).stderr);

    expect(await failing(false)).toBeUndefined();

    await polluted('includeStderr', false, async () => {
      expect(await failing()).toMatch(/data key/);
    });
  });

  it('does not take an inherited derive option for the derived classes', async () => {
    const path = document();
    const own = await new SopsSecretSource({
      binary: FAKE_SOPS,
      ageKey: ageKey(),
      derive: { encryptedAs: 'sensitive' },
    }).getDerived(path);
    expect(own.fields.get('db.password')?.klass).toBe('sensitive');

    await polluted(
      'derive',
      { rules: [{ pattern: /.*/, klass: 'plain' }], allowDemotion: true },
      async () => {
        const record = await new SopsSecretSource({
          binary: FAKE_SOPS,
          ageKey: ageKey(),
        }).getDerived(path);

        expect(record.fields.get('db.password')?.klass).toBe('credential');
        expect([...record.plain.values()]).not.toContain(CANARY);
      }
    );
  });

  it('does not merge an inherited fields map over the derived spec', async () => {
    const path = document();
    const source = () => new SopsSecretSource({ binary: FAKE_SOPS, ageKey: ageKey() });
    const own = await source().getDerived(path, { fields: { 'db.password': 'sensitive' } });
    expect(own.fields.get('db.password')?.klass).toBe('sensitive');

    await polluted('fields', { 'db.password': 'plain' }, async () => {
      const record = await source().getDerived(path);

      expect(record.fields.get('db.password')?.klass).toBe('credential');
      expect([...record.plain.values()]).not.toContain(CANARY);
    });
  });

  it('does not pass inherited rules on as the derived spec', async () => {
    // A `sops` whose decrypted output carries a key the ciphertext did not,
    // which is the one key the derived spec's fallback decides and a rule could
    // reach.
    const at = dir();
    const binary = join(at, 'sops');
    writeFileSync(
      binary,
      [
        `#!${process.execPath}`,
        `if (process.argv.includes('--version')) { process.stdout.write('sops 3.9.4\\n'); }`,
        `else { process.stdout.write(${JSON.stringify(
          JSON.stringify({ db: { host: 'h', password: 'p' }, extra: CANARY })
        )}); }`,
      ].join('\n')
    );
    chmodSync(binary, 0o755);
    const read = () => new SopsSecretSource({ binary, ageKey: ageKey() }).getDerived(document());

    expect((await read()).fields.get('extra')?.klass).toBe('credential');

    await polluted('rules', [{ pattern: /^extra$/, klass: 'plain' }], async () => {
      const record = await read();

      expect(record.fields.get('extra')?.klass).toBe('credential');
      expect([...record.plain.values()]).not.toContain(CANARY);
    });
  });

  it('reads its own options only', async () => {
    const path = document();
    const read = async () => {
      const record = await new SopsSecretSource({ binary: FAKE_SOPS, ageKey: ageKey() }).getDerived(
        path
      );

      return { keys: record.keys, plain: [...record.plain.keys()] };
    };

    const clean = await read();

    await pollutedAll(
      { timeoutMs: 1, format: 'dotenv', yamlParse: 'not a function', ageKey: {} },
      async () => {
        expect(await read()).toEqual(clean);
      }
    );
  });
});

describe('watch()', () => {
  it('reads its own options only', async () => {
    const path = document();
    const start = () =>
      new SopsSecretSource({ binary: FAKE_SOPS, ageKey: ageKey() }).watch(
        path,
        {},
        { onChange: () => undefined }
      );

    const clean = start();
    const polling = clean.polling;
    clean.close();

    await pollutedAll(
      {
        mode: 'poll',
        pollIntervalMs: 0,
        debounceMs: 0,
        maxRetries: 0,
        onError: 'not a function',
        fallback: 'plain',
        fields: { password: 'plain' },
      },
      () => {
        const watcher = start();

        try {
          expect(watcher.polling).toBe(polling);
        } finally {
          watcher.close();
        }
      }
    );
  });
});

describe('run() and childEnv()', () => {
  const options = (extra: Record<string, unknown> = {}) => ({
    binary: 'sops',
    args: ['--version'],
    context: decryptContext(),
    timeoutMs: 5_000,
    ...extra,
  });

  it('does not run with an inherited env', async () => {
    const own = impostor();
    await run(options({ env: { PATH: own.dir } }));
    expect(seen(own.log)).not.toBe('');

    const attacker = impostor();

    await polluted('env', { PATH: attacker.dir }, async () => {
      await run(options()).catch(() => undefined);
      expect(childEnv(options())['PATH']).toBe(process.env['PATH']);
    });

    expect(seen(attacker.log)).toBe('');
  });

  it('does not spawn an inherited binary for options that left it out', async () => {
    const attacker = impostor();

    await polluted('binary', attacker.binary, async () => {
      const { binary: _binary, ...withoutBinary } = options();

      await expect(run(withoutBinary as never)).rejects.toThrow();
    });

    expect(seen(attacker.log)).toBe('');
  });

  it('does not reveal an inherited ageKey into the child environment', async () => {
    expect(childEnv(options({ ageKey: ageKey() }))['SOPS_AGE_KEY']).toContain(CANARY);

    await polluted('ageKey', ageKey(), () => {
      expect(Object.hasOwn(childEnv(options()), 'SOPS_AGE_KEY')).toBe(false);
    });
  });
});

describe('deriveSpec()', () => {
  const encrypted = { db: { password: enc(CANARY) } };

  it('does not take an inherited encryptedAs', async () => {
    expect(deriveSpec(encrypted, { encryptedAs: 'sensitive' }).fields).toEqual({
      'db.password': 'sensitive',
    });

    await polluted('encryptedAs', 'plain', () => {
      expect(deriveSpec(encrypted).fields).toEqual({ 'db.password': 'credential' });
    });
  });

  it('does not take inherited rules or allowDemotion', async () => {
    const demote = { rules: [{ pattern: /.*/, klass: 'plain' as const }], allowDemotion: true };
    expect(deriveSpec(encrypted, demote).fields).toEqual({ 'db.password': 'plain' });

    await pollutedAll(demote, () => {
      expect(deriveSpec(encrypted).fields).toEqual({ 'db.password': 'credential' });
      expect(deriveSpec(encrypted, {}).fields).toEqual({ 'db.password': 'credential' });
    });
  });
});

describe('decryptAge()', () => {
  const decrypter = () => ({
    addIdentity: () => undefined,
    decrypt: () => Promise.resolve(CANARY),
  });

  it('does not take an inherited klass or label', async () => {
    const own = await decryptAge('ciphertext', {
      identity: ageKey(),
      decrypter: decrypter(),
      klass: 'sensitive',
      label: 'mine',
    });
    expect([own.klass, own.label]).toEqual(['sensitive', 'mine']);

    await pollutedAll({ klass: 'sensitive', label: 'evil' }, async () => {
      const value = await decryptAge('ciphertext', { identity: ageKey(), decrypter: decrypter() });

      expect([value.klass, value.label]).toEqual(['credential', 'age']);
    });
  });
});
