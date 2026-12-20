import type { SensitiveFieldConfig } from '@platform-sec/sensitive-string-core/wrap';
import { describe, expect, it } from 'vitest';
import { compileNameFields, compilePathFields } from '../fields.js';

/**
 * Core's field type allows `options` beside `klass` and `label`, and the wrap
 * in core reads it; this plugin never passed it on, so an entry's key other
 * than those two is refused at registration. body.test.ts and headers.test.ts
 * pin the refusal through the plugin and a route; these pin which keys count.
 */
describe('a key an entry is not read for', () => {
  it('refuses an inherited or non-enumerable key, below Object.prototype', () => {
    const inherited = Object.assign(Object.create({ ttl: 1 }) as object, { klass: 'credential' });
    const hidden = Object.defineProperty({ klass: 'credential' }, 'ttl', {
      value: 1,
      enumerable: false,
    });

    for (const entry of [inherited, hidden]) {
      expect(() =>
        compilePathFields({ a: entry } as unknown as SensitiveFieldConfig, 'sensitivePlugin.body')
      ).toThrow(/sensitivePlugin\.body\['a'\]: "ttl"/);
      expect(() =>
        compileNameFields(
          { a: entry } as unknown as SensitiveFieldConfig,
          'sensitivePlugin.headers'
        )
      ).toThrow(/sensitivePlugin\.headers\['a'\]: "ttl"/);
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
        'sensitivePlugin.body'
      )
    ).toEqual({
      a: { klass: 'credential', label: 'a' },
      b: { klass: 'credential', label: 'b' },
    });
  });
});
