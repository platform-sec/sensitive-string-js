import type { SensitiveFieldConfig } from '@platform-sec/sensitive-string-core/wrap';
import { describe, expect, it } from 'vitest';
import { compileNameFields, compilePathFields } from '../fields.js';
import { sensitiveBody } from '../body.js';
import { sensitiveHeaders } from '../headers.js';

/**
 * Field maps are validated when a middleware is constructed, so these are the
 * failures an application sees at startup rather than on the request that
 * happens to carry the field.
 */
describe('compilePathFields', () => {
  it('defaults a label to the last path segment', () => {
    expect(compilePathFields({ 'creditCard.number': 'credential' }, 'sensitiveBody')).toEqual({
      'creditCard.number': { klass: 'credential', label: 'number' },
    });
  });

  it('keeps an explicit label', () => {
    expect(
      compilePathFields({ 'user.tax': { klass: 'sensitive', label: 'ssn' } }, 'sensitiveBody')
    ).toEqual({ 'user.tax': { klass: 'sensitive', label: 'ssn' } });
  });

  it('accepts an empty map', () => {
    expect(compilePathFields({}, 'sensitiveBody')).toEqual({});
  });

  it('rejects a map that is not an object', () => {
    expect(() =>
      compilePathFields(null as unknown as SensitiveFieldConfig, 'sensitiveBody')
    ).toThrow(/must be an object/);
    expect(() =>
      compilePathFields('credential' as unknown as SensitiveFieldConfig, 'sensitiveBody')
    ).toThrow(/must be an object/);
  });

  it('names the offending path and the value it received', () => {
    expect(() =>
      compilePathFields({ password: null as unknown as 'credential' }, 'sensitiveBody')
    ).toThrow(/sensitiveBody\.fields\['password'\].*received null/s);
    expect(() =>
      compilePathFields({ password: { klass: 'nope' } as unknown as 'credential' }, 'sensitiveBody')
    ).toThrow(/received \{"klass":"nope"\}/);
    expect(() =>
      compilePathFields({ password: 42 as unknown as 'credential' }, 'sensitiveBody')
    ).toThrow(/received number/);
  });

  it('rejects every reserved path segment', () => {
    for (const segment of ['__proto__', 'constructor', 'prototype']) {
      expect(() => compilePathFields({ [`a.${segment}.b`]: 'sensitive' }, 'sensitiveBody')).toThrow(
        /reserved segment/
      );
    }
  });
});

describe('compileNameFields', () => {
  it('lower-cases the name and labels with it', () => {
    expect(compileNameFields({ 'X-Api-Key': 'credential' }, 'sensitiveHeaders')).toEqual({
      'x-api-key': { klass: 'credential', label: 'x-api-key' },
    });
  });

  it('does not treat a dot in a name as a path separator', () => {
    // Nothing walks a path here, so a name is only checked for being non-empty.
    expect(compileNameFields({ 'x.weird.name': 'sensitive' }, 'sensitiveHeaders')).toEqual({
      'x.weird.name': { klass: 'sensitive', label: 'x.weird.name' },
    });
  });

  it('rejects two names that differ only in case', () => {
    // Both name the same header, and the later one would otherwise silently
    // replace the class the earlier one declared.
    expect(() =>
      compileNameFields({ 'X-Api-Key': 'credential', 'x-api-key': 'sensitive' }, 'sensitiveHeaders')
    ).toThrow(/declares 'x-api-key' more than once/);
  });

  it('rejects an empty name', () => {
    expect(() => compileNameFields({ '': 'credential' }, 'sensitiveHeaders')).toThrow(
      /empty header name/
    );
  });
});

/**
 * Core's field type allows `options` beside `klass` and `label`, and the wrap
 * in core reads it; these middlewares never passed it on, so
 * `{ klass, options: { ttl } }` wrapped with no deadline and no error.
 */
describe('a key an entry is not read for', () => {
  it.each([
    ['options', { klass: 'credential', options: { ttl: 60_000 } }],
    ['ttl', { klass: 'credential', ttl: 60_000 }],
    ['lable', { klass: 'credential', lable: 'pw' }],
  ])('refuses %s, naming the path and the key', (name, entry) => {
    expect(() =>
      compilePathFields(
        { 'creds.password': entry } as unknown as SensitiveFieldConfig,
        'sensitiveBody'
      )
    ).toThrow(new RegExp(`sensitiveBody\\.fields\\['creds\\.password'\\]: "${name}" is not a key`));
    expect(() =>
      compileNameFields(
        { authorization: entry } as unknown as SensitiveFieldConfig,
        'sensitiveHeaders'
      )
    ).toThrow(new RegExp(`sensitiveHeaders\\.fields\\['authorization'\\]: "${name}"`));
  });

  it('refuses an inherited or non-enumerable key, below Object.prototype', () => {
    const inherited = Object.assign(Object.create({ ttl: 1 }) as object, { klass: 'credential' });
    const hidden = Object.defineProperty({ klass: 'credential' }, 'ttl', {
      value: 1,
      enumerable: false,
    });

    for (const entry of [inherited, hidden]) {
      expect(() =>
        compilePathFields({ a: entry } as unknown as SensitiveFieldConfig, 'sensitiveBody')
      ).toThrow(/"ttl"/);
    }
  });

  it('takes a key set to undefined, and constructor, as absent', () => {
    class Entry {
      klass = 'credential' as const;
    }

    expect(
      compilePathFields(
        {
          a: { klass: 'credential', options: undefined },
          b: new Entry(),
        } as unknown as SensitiveFieldConfig,
        'sensitiveBody'
      )
    ).toEqual({
      a: { klass: 'credential', label: 'a' },
      b: { klass: 'credential', label: 'b' },
    });
  });

  it('refuses a key the middleware options are not read for', () => {
    expect(() =>
      sensitiveBody({
        fields: { password: 'credential' },
        options: { ttl: 1 },
      } as unknown as Parameters<typeof sensitiveBody>[0])
    ).toThrow(
      /sensitiveBody options: "options" is not a key it reads; it reads fields, contentTypes/
    );
    expect(() =>
      sensitiveHeaders({
        fields: { authorization: 'credential' },
        contentTypes: ['application/json'],
      } as unknown as Parameters<typeof sensitiveHeaders>[0])
    ).toThrow(/sensitiveHeaders options: "contentTypes"/);
    expect(
      typeof sensitiveBody({
        fields: { password: 'credential' },
        contentTypes: ['application/json'],
      })
    ).toBe('function');
  });

  it('refuses through the middleware when it is built', () => {
    expect(() =>
      sensitiveBody({
        fields: { password: { klass: 'credential', options: { ttl: 1 } } },
      } as unknown as Parameters<typeof sensitiveBody>[0])
    ).toThrow(/"options"/);
    expect(() =>
      sensitiveHeaders({
        fields: { authorization: { klass: 'credential', ttl: 1 } },
      } as unknown as Parameters<typeof sensitiveHeaders>[0])
    ).toThrow(/"ttl"/);
  });
});
