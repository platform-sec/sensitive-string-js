/**
 * The `revocations` option (step 3e): a class's label and pattern lists are an
 * object it is given, not state of the process.
 *
 * `SensitiveString` is given `processRevocations`, the lists `revokeByLabel()`
 * and `revokeByPattern()` write, so nothing changes for it. A class from
 * `createSensitive()` with `revocationGuardKind` and no lists is reached by
 * `revoke()`, a registry and a payload marked revoked, never by a label; given
 * `new Revocations()` it is reached by those lists alone.
 */

import util from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { bindSensitive, createSensitive, Sensitive } from '@platform-sec/sensitive-string-lite';
import * as entry from '@platform-sec/sensitive-string-lite/revocation';
import {
  isRevoked,
  processRevocations,
  pruneRevocations,
  revocationCount,
  revocationGuard,
  revocationGuardKind,
  RevocationList,
  Revocations,
  revoke,
  revokeByLabel,
  revokeByPattern,
  RevokedSensitiveValueError,
} from '@platform-sec/sensitive-string-lite/revocation';
import { concat, substring } from '@platform-sec/sensitive-string-lite/strings';
import { SensitiveString } from '../index.js';

const CANARY = 'LEAKED_SECRET_revocations_7c40d2';

function caught(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }

  throw new Error('expected a throw');
}

afterEach(() => {
  pruneRevocations(Date.now() + 1);
});

describe('a class with the kind and no lists', () => {
  const Bare = createSensitive({ kinds: [revocationGuardKind] });

  it('is not reached by the process lists', () => {
    const value = new Bare(CANARY, 'sensitive', 'listed');

    revokeByLabel('listed', 'rotated');
    revokeByPattern(/^list/, 'rotated');

    expect(isRevoked(value)).toBe(false);
    expect(value.reveal(undefined)).toBe(CANARY);
    expect(util.inspect(value)).not.toContain('REVOKED');
  });

  it('is still reached by revoke(), a registry and a payload marked revoked', () => {
    const revoked = new Bare(CANARY, 'sensitive', 'one');
    revoke(revoked, 'compromised', undefined);
    expect(caught(() => revoked.reveal(undefined))).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'instance',
    });

    const registry = new RevocationList();
    const registered = new Bare(CANARY, 'sensitive', 'two', {
      guards: [revocationGuard(registry)],
    });
    registry.revoke('two', 'rotated');
    expect(caught(() => registered.reveal(undefined))).toMatchObject({ scope: 'registry' });

    const wired = Bare.deserialize({
      __sensitive: true,
      klass: 'sensitive',
      label: 'three',
      value: CANARY,
      revoked: true,
    });
    expect(caught(() => wired.reveal(undefined))).toMatchObject({ scope: 'wire' });
  });
});

describe('a class given its own lists', () => {
  it('is revoked by its lists, by label and by pattern', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const byLabel = new Own(CANARY, 'credential', 'api_key');
    const byPattern = new Own(CANARY, 'sensitive', 'session_42');
    const untouched = new Own(CANARY, 'sensitive', 'other');
    // Never read, so only an inspection's own search of the lists can see it.
    const inspected = new Own(CANARY, 'credential', 'api_key');

    expect(byLabel.reveal(undefined)).toBe(CANARY);

    revocations.revokeByLabel('api_key', 'rotated');
    revocations.revokeByPattern(/^session_\d+$/, 'logged out');

    const label = caught(() => byLabel.reveal(undefined));
    expect(label).toMatchObject({
      constructor: RevokedSensitiveValueError,
      scope: 'label',
      reason: 'rotated',
    });
    expect(String((label as Error).message)).not.toContain(CANARY);
    expect(caught(() => byPattern.reveal(undefined))).toMatchObject({
      scope: 'pattern',
      reason: 'logged out',
    });
    expect(untouched.reveal(undefined)).toBe(CANARY);
    expect(revocations.count()).toEqual({ labels: 1, patterns: 1 });
    expect(util.inspect(inspected)).toContain('REVOKED');
    expect(util.inspect(inspected)).not.toContain(CANARY);
    expect(util.inspect(untouched)).not.toContain('REVOKED');
  });

  it('is not reached by the process lists or by another class', () => {
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations: new Revocations() });
    const otherLists = new Revocations();
    createSensitive({ kinds: [revocationGuardKind], revocations: otherLists });
    const value = new Own(CANARY, 'sensitive', 'shared_label');

    revokeByLabel('shared_label', 'process');
    otherLists.revokeByLabel('shared_label', 'another class');

    expect(value.reveal(undefined)).toBe(CANARY);
    expect(isRevoked(value)).toBe(false);
  });

  it('does not reach SensitiveString', () => {
    const revocations = new Revocations();
    createSensitive({ kinds: [revocationGuardKind], revocations });
    const facade = new SensitiveString(CANARY, 'sensitive', 'facade_label');

    revocations.revokeByLabel('facade_label', 'class lists');

    expect(facade.reveal()).toBe(CANARY);
    expect(revocationCount()).toEqual({ labels: 0, patterns: 0 });
  });

  it('reaches every class it was given', () => {
    const revocations = new Revocations();
    const First = createSensitive({ kinds: [revocationGuardKind], revocations });
    class Second extends Sensitive {
      static {
        bindSensitive(this, { kinds: [revocationGuardKind], revocations });
      }
    }
    const first = new First(CANARY, 'sensitive', 'both');
    const second = new Second(CANARY, 'sensitive', 'both');

    revocations.revokeByLabel('both', 'rotated');

    expect(isRevoked(first)).toBe(true);
    expect(isRevoked(second)).toBe(true);
  });

  it('reaches a derivative through the labels of its sources', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const left = new Own(CANARY, 'sensitive', 'left');
    const right = new Own('tail', 'sensitive', 'right');
    const joined = concat(left, right, undefined);
    const part = substring(left, 0, 4, undefined);

    revocations.revokeByLabel('left', 'rotated');

    expect(caught(() => joined.reveal(undefined))).toMatchObject({ scope: 'label' });
    expect(caught(() => part.reveal(undefined))).toMatchObject({ scope: 'label' });
    expect(right.reveal(undefined)).toBe('tail');
  });

  it('searches again once the lists change, after a clean read', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const value = new Own(CANARY, 'sensitive', 'later');

    expect(value.reveal(undefined)).toBe(CANARY);
    revocations.revokeByLabel('unrelated', 'noise');
    expect(value.reveal(undefined)).toBe(CANARY);
    revocations.revokeByPattern(/^lat/, 'now');

    expect(caught(() => value.reveal(undefined))).toMatchObject({ scope: 'pattern' });
  });

  it('keeps a refusal latched when the entry behind it is pruned', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const seen = new Own(CANARY, 'sensitive', 'pruned');
    const unseen = new Own(CANARY, 'sensitive', 'pruned');

    revocations.revokeByLabel('pruned', 'rotated');
    expect(isRevoked(seen)).toBe(true);
    expect(revocations.prune(Date.now() + 1)).toBe(1);
    expect(revocations.count()).toEqual({ labels: 0, patterns: 0 });

    expect(isRevoked(seen)).toBe(true);
    expect(unseen.reveal(undefined)).toBe(CANARY);
  });

  it('checks a registry given to a value as well as the lists', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const registry = new RevocationList();
    const listed = new Own(CANARY, 'sensitive', 'listed', { guards: [revocationGuard(registry)] });
    const registered = new Own(CANARY, 'sensitive', 'registered', {
      guards: [revocationGuard(registry)],
    });

    revocations.revokeByLabel('listed', 'by the lists');
    registry.revoke('registered', 'by the registry');

    expect(caught(() => listed.reveal(undefined))).toMatchObject({ scope: 'label' });
    expect(caught(() => registered.reveal(undefined))).toMatchObject({ scope: 'registry' });
  });

  it('reaches a value rebuilt from the wire, and one marked revoked is refused', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const sent = new Own(CANARY, 'sensitive', 'sent').serialize(undefined);
    const rebuilt = Own.deserialize(sent);

    revocations.revokeByLabel('sent', 'rotated');

    expect(caught(() => rebuilt.reveal(undefined))).toMatchObject({ scope: 'label' });

    const marked = Own.deserialize({ ...sent, label: 'fresh', revoked: true });
    revocations.prune(Date.now() + 1);
    expect(caught(() => marked.reveal(undefined))).toMatchObject({ scope: 'wire' });
  });

  it('names the method as called, and keeps the label and pattern rules', () => {
    const revocations = new Revocations();

    expect(() => revocations.revokeByLabel('', 'x')).toThrow(
      'revokeByLabel: label must not be empty'
    );
    expect(() => revocations.revokeByLabel(7 as never, 'x')).toThrow(
      'revokeByLabel: label must be a string, received number'
    );
    expect(() => revocations.revokeByPattern(/^(a+)+$/, 'x')).toThrow(
      /^revokeByPattern: .*nested quantifier/
    );
    expect(() => revocations.prune(Number.NaN)).toThrow(
      'prune: olderThan must be a valid Date or a finite number'
    );
    expect(revocations.count()).toEqual({ labels: 0, patterns: 0 });
  });

  it('copies a pattern without its g and y flags', () => {
    const revocations = new Revocations();
    const Own = createSensitive({ kinds: [revocationGuardKind], revocations });
    const pattern = /^gy_/gy;
    const first = new Own(CANARY, 'sensitive', 'gy_one');
    const second = new Own(CANARY, 'sensitive', 'gy_two');

    revocations.revokeByPattern(pattern, 'stateful');
    pattern.compile('^nothing$');

    expect(isRevoked(first)).toBe(true);
    expect(isRevoked(second)).toBe(true);
  });
});

describe('processRevocations', () => {
  it('are the lists revokeByLabel() writes, and SensitiveString reads them', () => {
    const facade = new SensitiveString(CANARY, 'sensitive', 'process_label');
    const Process = createSensitive({
      kinds: [revocationGuardKind],
      revocations: processRevocations,
    });
    const lite = new Process(CANARY, 'sensitive', 'process_label');
    const other = new SensitiveString(CANARY, 'sensitive', 'by_method');

    revokeByLabel('process_label', 'rotated');
    processRevocations.revokeByLabel('by_method', 'rotated');

    expect(caught(() => facade.reveal())).toMatchObject({ scope: 'label' });
    expect(caught(() => lite.reveal(undefined))).toMatchObject({ scope: 'label' });
    expect(caught(() => other.reveal())).toMatchObject({ scope: 'label' });
    expect(revocationCount()).toEqual(processRevocations.count());
    expect(revocationCount()).toEqual({ labels: 2, patterns: 0 });
  });

  it('keep the function names in their messages', () => {
    expect(() => revokeByLabel('', 'x')).toThrow('revokeByLabel: label must not be empty');
    expect(() => pruneRevocations(Number.NaN)).toThrow(
      'pruneRevocations: olderThan must be a valid Date or a finite number'
    );
  });
});

describe('the option', () => {
  it('takes only a Revocations', () => {
    const fake = {
      revokeByLabel() {},
      revokeByPattern() {},
      prune: () => 0,
      count: () => ({}),
    };

    for (const given of [fake, null, 'lists', new RevocationList()]) {
      expect(() =>
        createSensitive({ kinds: [revocationGuardKind], revocations: given as never })
      ).toThrow(/^createSensitive: revocations must be a Revocations, received /);
    }

    class Declared extends Sensitive {}
    expect(() =>
      bindSensitive(Declared, { kinds: [revocationGuardKind], revocations: fake as never })
    ).toThrow(/^bindSensitive: revocations must be a Revocations/);
  });

  it('needs revocationGuardKind, whose guard is what reads the lists', () => {
    expect(() => createSensitive({ revocations: new Revocations() })).toThrow(
      'createSensitive: revocations needs revocationGuardKind among the kinds'
    );
  });

  it('is exported with the lists and none of their internals', () => {
    expect(Object.keys(entry).sort()).toEqual(
      [
        'RevocationList',
        'Revocations',
        'RevokedSensitiveValueError',
        'isRevoked',
        'processRevocations',
        'pruneRevocations',
        'revocationCount',
        'revocationGuard',
        'revocationGuardKind',
        'revocationReason',
        'revoke',
        'revokeByLabel',
        'revokeByPattern',
        'revokedAt',
      ].sort()
    );
  });
});
