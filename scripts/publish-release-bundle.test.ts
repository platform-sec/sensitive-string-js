/**
 * Where `publish-release-bundle.mjs` sends the npm token.
 *
 * The script is the only thing between the `NPM_TOKEN` secret and npm. A
 * package npm already has must publish through trusted publishing with no real
 * token anywhere in npm's environment, because npm falls back to a token when
 * the OIDC exchange fails and a broken trusted publisher would then publish
 * green. Only a name npm has never seen gets the token.
 *
 * Each case runs the script as the workflow does, as a child process, with a
 * stub `npm` first on PATH that records its arguments and environment and
 * never contacts a registry, and with `fetch` replaced by a preload so the
 * registry lookups are scripted. The tarballs are not valid archives, so even
 * a real npm that slipped past the stub would refuse them.
 */
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'publish-release-bundle.mjs'
);

const CANARY_FIRST_PUBLISH = 'LEAKED_SECRET_first_publish_7f3a9c';
const CANARY_JOB_TOKEN = 'LEAKED_SECRET_node_auth_token_2b8e41';
const CANARY_ENV_CONFIG = 'LEAKED_SECRET_npm_config_auth_d05c6e';
const CANARIES = [CANARY_FIRST_PUBLISH, CANARY_JOB_TOKEN, CANARY_ENV_CONFIG];
const PLACEHOLDER = 'XXXXX-XXXXX-XXXXX-XXXXX';

const EXISTING = '@platform-sec/existing-package';
const UNSEEN = '@platform-sec/unseen-package';

// Records one JSON line per call. A dry run reports the tarball's own
// integrity keyed by package name, as npm 11 does (the name is in the fake
// tarball's text); STUB_REPORT_SHAPE=flat prints npm 10's unkeyed report, and
// STUB_REPORT_SHAPE=other-version a keyed report of another version. Anything
// else is refused, as an upload with no usable credential is.
const STUB_NPM = `#!/usr/bin/env node
const { appendFileSync, readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const args = process.argv.slice(2);
appendFileSync(process.env.STUB_LOG, JSON.stringify({ args, env: process.env }) + '\\n');
if (args.includes('--dry-run')) {
  const bytes = readFileSync(args[1]);
  const name = bytes.toString('utf8').replace('not a tarball: ', '');
  const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
  const version = process.env.STUB_REPORT_SHAPE === 'other-version' ? '0.9.0' : '1.0.0';
  const report = { id: name + '@' + version, name, version, integrity, entryCount: 1 };
  const flat = process.env.STUB_REPORT_SHAPE === 'flat';
  process.stdout.write(JSON.stringify(flat ? report : { [name]: report }));
  process.exit(0);
}
process.stderr.write('npm error code E404 stub refusal\\n');
process.exit(1);
`;

// Answers a package document with the status scripted for that name, and
// every version document with 404, so the script always tries to upload.
const FETCH_PRELOAD = `
const statuses = JSON.parse(process.env.REGISTRY_STATUS);
globalThis.fetch = async (url) => {
  const rest = decodeURIComponent(new URL(url).pathname.slice(1));
  const name = rest.split('/').slice(0, 2).join('/');
  const isVersion = rest.split('/').length > 2;
  const status = isVersion ? 404 : (statuses[name] ?? 404);
  return new Response(status === 200 ? '{}' : 'stub', { status });
};
`;

interface NpmCall {
  args: string[];
  env: Record<string, string>;
}

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'publish-release-bundle-'));
  mkdirSync(path.join(dir, 'bin'));
  writeFileSync(path.join(dir, 'bin', 'npm'), STUB_NPM);
  chmodSync(path.join(dir, 'bin', 'npm'), 0o755);
  writeFileSync(path.join(dir, 'fetch.mjs'), FETCH_PRELOAD);
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

// The name `pack-release-plan.mjs` gives a tarball, the only one the script publishes.
function tarballPath(name: string): string {
  return `packages/${name.replace(/^@/, '').replace('/', '-')}-1.0.0.tgz`;
}

function bundle(names: string[], paths: Record<string, string> = {}): string {
  const root = path.join(dir, 'bundle');
  mkdirSync(path.join(root, 'packages'), { recursive: true });
  const chunk = names.map((name) => {
    const tarball = paths[name] ?? tarballPath(name);
    mkdirSync(path.dirname(path.join(root, tarball)), { recursive: true });
    writeFileSync(path.join(root, tarball), `not a tarball: ${name}`);
    return {
      kind: 'publish',
      name,
      version: '1.0.0',
      access: 'public',
      tag: 'latest',
      tarball: { path: tarball },
    };
  });
  writeFileSync(path.join(root, 'publish-plan.json'), JSON.stringify({ plan: [chunk] }));
  return root;
}

function publish(
  root: string,
  options: {
    dryRun?: boolean;
    listFirstPublications?: boolean;
    statuses: Record<string, number>;
    env?: Record<string, string>;
  }
) {
  const log = path.join(dir, 'npm-calls.jsonl');
  const args = ['--import', path.join(dir, 'fetch.mjs'), SCRIPT, '--bundle', root];
  if (options.dryRun) args.push('--dry-run');
  if (options.listFirstPublications) args.push('--list-first-publications');
  // The stub directory comes first, ahead of the directory of the node binary,
  // which can hold a real npm. The working directory is not a git repository,
  // so the script's tagging could not touch one.
  const result = spawnSync(process.execPath, args, {
    cwd: dir,
    encoding: 'utf8',
    env: {
      PATH: [path.join(dir, 'bin'), path.dirname(process.execPath), '/usr/bin', '/bin'].join(
        path.delimiter
      ),
      HOME: dir,
      STUB_LOG: log,
      REGISTRY_STATUS: JSON.stringify(options.statuses),
      NODE_AUTH_TOKEN: PLACEHOLDER,
      ...options.env,
    },
  });
  const calls: NpmCall[] = existsSync(log)
    ? readFileSync(log, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as NpmCall)
    : [];
  return {
    status: result.status,
    stdout: result.stdout,
    output: `${result.stdout}${result.stderr}`,
    calls,
  };
}

const everyToken = {
  NPM_FIRST_PUBLISH_TOKEN: CANARY_FIRST_PUBLISH,
  NODE_AUTH_TOKEN: CANARY_JOB_TOKEN,
  'npm_config_//registry.npmjs.org/:_authToken': CANARY_ENV_CONFIG,
};

function expectNoCanary(call: NpmCall, except?: string) {
  const env = JSON.stringify(call.env);
  for (const canary of CANARIES) {
    if (canary !== except) expect(env).not.toContain(canary);
  }
}

describe('publish-release-bundle token routing', () => {
  it('publishes a package npm already has with only the placeholder, whatever the job set', () => {
    const run = publish(bundle([EXISTING]), { statuses: { [EXISTING]: 200 }, env: everyToken });

    expect(run.calls).toHaveLength(1);
    const [call] = run.calls;
    expect(call?.env['NODE_AUTH_TOKEN']).toBe(PLACEHOLDER);
    expect(call?.env).not.toHaveProperty('NPM_FIRST_PUBLISH_TOKEN');
    expectNoCanary(call!);
    // A refused upload names what to check, rather than passing on a token.
    expect(run.status).not.toBe(0);
    expect(run.output).toContain('npm refused the publish through trusted publishing');
  });

  it('hands the first-publication token to npm only for a name npm has never seen', () => {
    const run = publish(bundle([UNSEEN]), { statuses: {}, env: everyToken });

    expect(run.calls).toHaveLength(1);
    const [call] = run.calls;
    expect(call?.env['NODE_AUTH_TOKEN']).toBe(CANARY_FIRST_PUBLISH);
    expect(call?.env).not.toHaveProperty('NPM_FIRST_PUBLISH_TOKEN');
    expectNoCanary(call!, CANARY_FIRST_PUBLISH);
  });

  it('refuses a first publication without the token, before npm runs', () => {
    const run = publish(bundle([UNSEEN]), { statuses: {} });

    expect(run.calls).toHaveLength(0);
    expect(run.status).not.toBe(0);
    expect(run.output).toContain('NPM_FIRST_PUBLISH_TOKEN is not set');
  });

  it('gives a dry run no token on either route, and reports each route', () => {
    const run = publish(bundle([EXISTING, UNSEEN]), {
      dryRun: true,
      statuses: { [EXISTING]: 200 },
      env: everyToken,
    });

    expect(run.status).toBe(0);
    expect(run.calls).toHaveLength(2);
    for (const call of run.calls) {
      expect(call.args).toContain('--dry-run');
      expect(call.env['NODE_AUTH_TOKEN']).toBe(PLACEHOLDER);
      expectNoCanary(call);
    }
    expect(run.output).toContain(
      `${EXISTING}@1.0.0 would upload the packed tarball (1 files) through trusted publishing`
    );
    expect(run.output).toContain(
      `${UNSEEN}@1.0.0 would upload the packed tarball (1 files) through first publication`
    );
  });

  // npm 11 keys the output by name, and the first dry run on it read
  // `undefined` for the integrity. It failed, as it should: a report the
  // script cannot read must fail the dry run, never pass it.
  it.each(['flat', 'other-version'])('fails a dry run whose npm report is %s', (shape) => {
    const run = publish(bundle([EXISTING]), {
      dryRun: true,
      statuses: { [EXISTING]: 200 },
      env: { STUB_REPORT_SHAPE: shape },
    });

    expect(run.status).not.toBe(0);
    expect(run.output).toContain(`npm's publish report does not describe ${EXISTING}@1.0.0`);
    expect(run.output).not.toContain('would upload the packed tarball');
  });

  it('fails closed when the registry cannot say whether a name exists', () => {
    const run = publish(bundle([EXISTING]), { statuses: { [EXISTING]: 503 }, env: everyToken });

    expect(run.calls).toHaveLength(0);
    expect(run.status).not.toBe(0);
    expect(run.output).toContain('answered 503');
  });
});

describe('publish-release-bundle first-publication token', () => {
  it('publishes nothing when a later entry needs the token and it is not set', () => {
    const run = publish(bundle([EXISTING, UNSEEN]), { statuses: { [EXISTING]: 200 } });

    expect(run.calls).toHaveLength(0);
    expect(run.status).not.toBe(0);
    expect(run.output).toContain(`${UNSEEN}@1.0.0: ${UNSEEN} is not on npm`);
  });
});

describe('publish-release-bundle tarball paths', () => {
  // The workflow verifies the signature of every packages/*.tgz in the bundle,
  // and the plan itself is unsigned, so a path anywhere else is a file no
  // signature covered.
  for (const [what, tarball] of [
    ['outside packages/', 'other/platform-sec-existing-package-1.0.0.tgz'],
    ['in a subdirectory of packages/', 'packages/x/platform-sec-existing-package-1.0.0.tgz'],
    ['through ..', 'packages/../platform-sec-existing-package-1.0.0.tgz'],
    ['under another name', 'packages/platform-sec-unseen-package-1.0.0.tgz'],
  ] as const) {
    it(`refuses a tarball ${what}, before npm runs`, () => {
      const run = publish(bundle([EXISTING], { [EXISTING]: tarball }), {
        statuses: { [EXISTING]: 200 },
        env: everyToken,
      });

      expect(run.calls).toHaveLength(0);
      expect(run.status).not.toBe(0);
      expect(run.output).toContain(`only ${tarballPath(EXISTING)}, which the workflow verified`);
    });
  }

  it('refuses a symbolic link in place of the tarball', () => {
    const root = bundle([EXISTING]);
    const target = path.join(root, tarballPath(EXISTING));
    writeFileSync(path.join(dir, 'elsewhere.tgz'), 'not a signed tarball');
    rmSync(target);
    symlinkSync(path.join(dir, 'elsewhere.tgz'), target);

    const run = publish(root, { dryRun: true, statuses: { [EXISTING]: 200 } });

    expect(run.calls).toHaveLength(0);
    expect(run.status).not.toBe(0);
    expect(run.output).toContain('is not a regular file');
  });

  it('publishes nothing when any entry is out of place, the ones before it included', () => {
    const run = publish(
      bundle([EXISTING, UNSEEN], { [UNSEEN]: 'other/platform-sec-unseen-package-1.0.0.tgz' }),
      { statuses: { [EXISTING]: 200 }, env: everyToken }
    );

    expect(run.calls).toHaveLength(0);
    expect(run.status).not.toBe(0);
  });
});

describe('publish-release-bundle --list-first-publications', () => {
  it('prints only the names npm has never seen, and runs no npm', () => {
    const run = publish(bundle([EXISTING, UNSEEN]), {
      listFirstPublications: true,
      statuses: { [EXISTING]: 200 },
      env: everyToken,
    });

    expect(run.status).toBe(0);
    expect(run.calls).toHaveLength(0);
    expect(run.stdout.trim().split('\n')).toEqual([UNSEEN]);
    for (const canary of CANARIES) expect(run.output).not.toContain(canary);
  });

  it('prints nothing when every name is on npm', () => {
    const run = publish(bundle([EXISTING]), {
      listFirstPublications: true,
      statuses: { [EXISTING]: 200 },
    });

    expect(run.status).toBe(0);
    expect(run.stdout).toBe('');
  });

  it('fails closed when the registry cannot say whether a name exists', () => {
    const run = publish(bundle([EXISTING]), {
      listFirstPublications: true,
      statuses: { [EXISTING]: 503 },
    });

    expect(run.status).not.toBe(0);
    expect(run.output).toContain('answered 503');
  });
});
