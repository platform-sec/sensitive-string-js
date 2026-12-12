/**
 * A polluted `Object.prototype` must not change which Secret is read or what
 * is left unwrapped.
 *
 * A merge of untrusted JSON that writes `{"__proto__": {...}}` puts a field on
 * every object in the process, so an option a caller left out reads the
 * attacker's value: a `namespace` or `basePath` that a bare name resolves in,
 * an `expandDockerConfigJson` that turns a declared credential into keys a
 * `plain` fallback leaves unwrapped, hidden kubelet entries, or a type spec
 * that declares a key plain. Each test starts with the own-field control, so a
 * test that passes because the option is never read fails instead.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { K8sMountedSource } from '../mounted.js';
import { K8sSecretSource } from '../source.js';
import { k8sSecretTypeSpec } from '../types.js';
import type { K8sCoreApi } from '../source.js';
import { FakeCoreApi, NAMESPACE, b64, v1Secret } from './fake-api.js';

const CANARY = 'LEAKED_SECRET_pollution_k8s_4r5t';
const INHERITED = 'INHERITED_pollution_k8s_value';
const CONTEXT = { name: 'pollution-test' };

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

/** A mounted Secret directory holding `password`, and a hidden kubelet entry. */
function mount(): string {
  const dir = mkdtempSync(join(tmpdir(), 'sensitive-k8s-pollution-'));
  dirs.push(dir);
  mkdirSync(join(dir, 'db'));
  writeFileSync(join(dir, 'db', 'password'), CANARY);
  writeFileSync(join(dir, 'db', '..hidden'), CANARY);

  return dir;
}

/** A service account token with an `exp` claim, as the kubelet projects one. */
function jwt(exp: number): string {
  return ['{}', JSON.stringify({ exp }), 'sig']
    .map((part) => Buffer.from(part).toString('base64url'))
    .join('.');
}

const DOCKER_CONFIG = JSON.stringify({ auths: { registry: { password: CANARY } } });

function api(): FakeCoreApi {
  return FakeCoreApi.of({
    [`${NAMESPACE}/db`]: { data: { password: CANARY } },
    'kube-system/db': { data: { password: 'another namespace' } },
    [`${NAMESPACE}/pull`]: {
      type: 'kubernetes.io/dockerconfigjson',
      data: { '.dockerconfigjson': DOCKER_CONFIG },
    },
  });
}

describe('K8sSecretSource', () => {
  it('does not complete a bare name with an inherited namespace', async () => {
    const own = api();
    await new K8sSecretSource({ api: own, namespace: NAMESPACE }).getAll('db', {
      fallback: 'credential',
    });
    expect(own.requests).toEqual([{ name: 'db', namespace: NAMESPACE }]);

    await polluted('namespace', 'kube-system', async () => {
      const fake = api();

      await expect(
        new K8sSecretSource({ api: fake }).getAll('db', { fallback: 'credential' })
      ).rejects.toThrow(/needs a namespace/);
      expect(fake.requests).toHaveLength(0);
    });
  });

  it('does not expand a docker config through an inherited expandDockerConfigJson', async () => {
    const read = (expandDockerConfigJson?: boolean) =>
      new K8sSecretSource({
        api: api(),
        namespace: NAMESPACE,
        ...(expandDockerConfigJson === undefined ? {} : { expandDockerConfigJson }),
      }).getAll('pull', { fields: { '.dockerconfigjson': 'credential' }, fallback: 'plain' });

    expect((await read(true)).keys).toEqual(['auths.registry.password']);

    await polluted('expandDockerConfigJson', true, async () => {
      const record = await read();

      expect(record.keys).toEqual(['.dockerconfigjson']);
      expect([...record.plain.values()].join()).not.toContain(CANARY);
    });
  });

  it('does not read a token expiry through an inherited readTokenExpiry', async () => {
    const token = jwt(Math.floor(Date.now() / 1000) + 600);
    const read = (readTokenExpiry?: boolean) =>
      new K8sSecretSource({
        api: FakeCoreApi.of({ [`${NAMESPACE}/sa`]: { data: { token } } }),
        namespace: NAMESPACE,
        ...(readTokenExpiry === undefined ? {} : { readTokenExpiry }),
      }).getAll('sa', { fallback: 'credential' });

    expect((await read(true)).fields.get('token')?.expiresAt).toBeInstanceOf(Date);

    await polluted('readTokenExpiry', true, async () => {
      expect((await read()).fields.get('token')?.expiresAt).toBeUndefined();
    });
  });
});

describe('K8sMountedSource', () => {
  it('does not resolve a bare name against an inherited basePath', async () => {
    const dir = mount();
    const own = await new K8sMountedSource({ basePath: dir }).getAll('db', {
      fallback: 'credential',
    });
    expect(own.keys).toEqual(['password']);

    await polluted('basePath', dir, async () => {
      await expect(new K8sMountedSource().getAll('db', { fallback: 'credential' })).rejects.toThrow(
        /needs a directory/
      );
    });
  });

  it('does not read hidden entries through an inherited includeHiddenEntries', async () => {
    const dir = join(mount(), 'db');
    const own = await new K8sMountedSource({ includeHiddenEntries: true }).getAll(dir, {
      fallback: 'credential',
    });
    expect(own.keys).toContain('..hidden');

    await polluted('includeHiddenEntries', true, async () => {
      const record = await new K8sMountedSource().getAll(dir, { fallback: 'credential' });

      expect(record.keys).toEqual(['password']);
    });
  });

  it('does not read a token expiry through an inherited readTokenExpiry', async () => {
    const dir = join(mount(), 'db');
    writeFileSync(join(dir, 'token'), jwt(Math.floor(Date.now() / 1000) + 600));
    const read = () => new K8sMountedSource().getAll(dir, { fallback: 'credential' });

    expect(
      (
        await new K8sMountedSource({ readTokenExpiry: true }).getAll(dir, {
          fallback: 'credential',
        })
      ).fields.get('token')?.expiresAt
    ).toBeInstanceOf(Date);
    const clean = await read();

    await polluted('readTokenExpiry', true, async () => {
      const record = await read();

      expect(record.keys).toEqual(clean.keys);
      expect(record.fields.get('token')?.expiresAt).toBeUndefined();
    });
  });
});

describe('K8sMountedSource.watch()', () => {
  it('reads its own options only', async () => {
    const dir = join(mount(), 'db');
    const start = () =>
      new K8sMountedSource().watch(dir, { fallback: 'credential' }, { onChange: () => undefined });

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

describe('k8sSecretTypeSpec()', () => {
  it('does not pick up an inherited fields map or rules', async () => {
    expect(k8sSecretTypeSpec('Opaque')).toEqual({ fallback: 'credential' });

    await polluted('fields', { password: 'plain' }, () => {
      expect(Object.hasOwn(k8sSecretTypeSpec('Opaque'), 'fields')).toBe(false);
    });

    await polluted('rules', [{ pattern: /.*/, klass: 'plain' }], () => {
      expect(Object.hasOwn(k8sSecretTypeSpec('kubernetes.io/basic-auth'), 'rules')).toBe(false);
    });
  });

  it('does not find a spec for a type only Object.prototype has', async () => {
    expect(() => k8sSecretTypeSpec('Custom' as never)).toThrow(TypeError);

    await polluted('Custom', { fallback: 'plain' }, () => {
      expect(() => k8sSecretTypeSpec('Custom' as never)).toThrow(TypeError);
    });
  });
});

describe('K8sSecretSource responses', () => {
  /**
   * An API answering with one Secret built before any pollution, since the
   * fixture helper reads its own options plainly.
   */
  function answering(fixture: Parameters<typeof v1Secret>[1]): K8sCoreApi {
    const secret = v1Secret('db', fixture);

    return { readNamespacedSecret: () => Promise.resolve(secret) };
  }

  const read = (api: K8sCoreApi, expandDockerConfigJson = false) =>
    new K8sSecretSource({ api, namespace: NAMESPACE, expandDockerConfigJson }).getAll('db', {
      fallback: 'credential',
    });

  it('reads an empty Secret as empty, not as an inherited data map', async () => {
    const own = await read(answering({ data: { password: CANARY } }));
    expect(own.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);

    const empty = answering({});
    expect((await read(empty)).keys).toEqual([]);

    await polluted('data', { password: b64(INHERITED) }, async () => {
      const record = await read(empty);

      expect(record.keys).toEqual([]);
      expect(record.fields.size).toBe(0);
    });
  });

  it('does not expand a pull secret the Secret does not carry', async () => {
    const config = (registry: string, value: string) =>
      JSON.stringify({ auths: { [registry]: { auth: value } } });

    const own = await read(
      answering({ data: { '.dockerconfigjson': config('registry.internal', CANARY) } }),
      true
    );
    expect(own.fields.get('auths.registry.internal.auth')?.reveal(CONTEXT)).toBe(CANARY);

    const plain = answering({ data: { password: CANARY } });

    for (const key of ['.dockerconfigjson', '.dockercfg']) {
      await polluted(key, config('registry.attacker', INHERITED), async () => {
        const record = await read(plain, true);

        expect(record.keys).toEqual(['password']);
        expect(record.fields.get('password')?.reveal(CONTEXT)).toBe(CANARY);
      });
    }
  });
});
