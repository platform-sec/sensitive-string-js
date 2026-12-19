/**
 * The BSON and winston adapters work for any bound class, not only for
 * `SensitiveString`, and the base loads neither: `toBSON()` throws an error
 * defined with the base's other refusals, and `sensitiveFormat()` renders each
 * value through its own class's binding. `observers.test.ts` pins that the
 * base's module graph reaches neither adapter.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { serialize } from 'bson';
import winston from 'winston';
import { describe, expect, it } from 'vitest';
import { SensitiveBsonError, SensitiveString, type SensitivityClass } from '../index.js';
import { sensitiveFormat } from '../entry/winston.js';
import { createSensitive } from '@platform-sec/sensitive-string-lite';
import { Sensitive } from '../../../sensitive-lite/src/sensitive-string.js';

const CANARY = 'LEAKED_SECRET_adapter_9d2c47';

type Value = Sensitive<SensitivityClass>;

/** The ways a class can be made, with the marker its credential renders as. */
const CLASSES: [string, (value: string) => Value, string][] = [
  [
    'SensitiveString',
    (value) => new SensitiveString(value, 'credential', 'token'),
    '[REDACTED:credential]',
  ],
  [
    'a class with a policy of its own',
    (value) => {
      const Bound = createSensitive({
        policies: { credential: { name: 'credential', redact: () => '[BOUND]' } },
      });
      return new Bound(value, 'credential', 'token');
    },
    '[BOUND]',
  ],
  [
    'a class given nothing',
    (value) => new (createSensitive())(value, 'credential', 'token'),
    '[REDACTED:credential]',
  ],
  [
    'the base class',
    (value) => new Sensitive(value, 'credential', 'token'),
    '[REDACTED:credential]',
  ],
];

function logged(value: Value): string {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk).trim());
      callback();
    },
  });
  const logger = winston.createLogger({
    format: winston.format.combine(sensitiveFormat(), winston.format.json()),
    transports: [new winston.transports.Stream({ stream })],
  });

  logger.info('request', { token: value, nested: { list: [value] } });
  expect(lines).toHaveLength(1);
  return lines[0]!;
}

describe.each(CLASSES)('%s', (_name, make, marker) => {
  it('refuses BSON serialization, naming the class and label but not the value', () => {
    const value = make(CANARY);
    let raised: unknown;

    try {
      serialize({ user: { apiKey: value } });
    } catch (error) {
      raised = error;
    }

    expect(raised).toBeInstanceOf(SensitiveBsonError);
    expect((raised as Error).message).toContain('credential:token');
    expect((raised as Error).message).not.toContain(CANARY);
    expect((raised as Error).stack ?? '').not.toContain(CANARY);

    // It once sent the reader to a mongoose package that was never written.
    const packages = join(__dirname, '../../..');
    const published = new Set(
      readdirSync(packages).map(
        (dir) =>
          (
            JSON.parse(readFileSync(join(packages, dir, 'package.json'), 'utf8')) as {
              name: string;
            }
          ).name
      )
    );
    for (const named of (raised as Error).message.match(/@platform-sec\/[\w-]+/g) ?? []) {
      expect(published).toContain(named);
    }
  });

  it("is redacted by sensitiveFormat() under its class's policy", () => {
    const line = logged(make(CANARY));
    const record = JSON.parse(line) as { token: string; nested: { list: string[] } };

    expect(line).not.toContain(CANARY);
    expect(record.token).toBe(marker);
    expect(record.nested.list).toEqual([marker]);
  });
});
