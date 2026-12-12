/**
 * A polluted `Object.prototype` must not decide what is counted or emitted.
 *
 * The collector, both exporters and the count filters each take a settings
 * object whose fields are mostly left out. Read off the caller's object, a
 * field left out came from `Object.prototype` instead. A merge of untrusted
 * JSON that wrote `{"__proto__": {"trackReveals": false}}` stopped counting
 * reveals, one that wrote `dimensions` put context names into every series,
 * and one that wrote `port` or `protocol` sent the metrics somewhere else.
 *
 * Each case pollutes around the construction alone, which is where the
 * settings are read, and sends after the field is gone again.
 */
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { createServer, type Server, type Socket as TcpSocket } from 'node:net';

import {
  RevealDuringRedactionError,
  SensitiveString,
  getCurrentRevealContext,
  withRevealContext,
} from '@platform-sec/sensitive-string-core';
import { afterEach, describe, expect, it } from 'vitest';

import { createMetricsCollector, type MetricsCollector } from '../collector.js';
import { PrometheusExporter } from '../prometheus.js';
import { StatsDExporter, type StatsDExporterConfig } from '../statsd.js';

const CANARY = 'LEAKED_SECRET_metrics_pollution_9o0p1a';

const prototype = Object.prototype as unknown as Record<string, unknown>;

const running: MetricsCollector[] = [];

afterEach(() => {
  for (const collector of running.splice(0)) {
    collector.stop();
  }
});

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

/** A started collector that has seen one redaction and one audited reveal. */
function active(collector: MetricsCollector): MetricsCollector {
  running.push(collector);
  collector.start();

  const value = new SensitiveString(CANARY, 'sensitive', 'ssn');

  expect(String(value)).not.toContain(CANARY);
  withRevealContext({ name: 'checkout-ctx', auditReveal: collector.auditReveal }, () =>
    value.reveal()
  );

  return collector;
}

describe('createMetricsCollector reads only what the caller set', () => {
  it('counts reveals under an inherited trackReveals, and not under an own false', () => {
    expect(active(createMetricsCollector({ trackReveals: false })).getRevealCount()).toBe(0);

    const collector = polluted('trackReveals', false, () => createMetricsCollector());

    expect(active(collector).getRevealCount()).toBe(1);
  });

  it('counts redactions under an inherited trackRedactions, and not under an own false', () => {
    expect(active(createMetricsCollector({ trackRedactions: false })).getRedactionCount()).toBe(0);

    const collector = polluted('trackRedactions', false, () => createMetricsCollector());

    expect(active(collector).getRedactionCount()).toBe(1);
  });

  it('emits context names for own dimensions, and not for inherited ones', () => {
    const exported = (collector: MetricsCollector) =>
      new PrometheusExporter(active(collector)).export();

    expect(exported(createMetricsCollector({ dimensions: ['label', 'context'] }))).toContain(
      'checkout-ctx'
    );

    const collector = polluted('dimensions', ['label', 'context'], () => createMetricsCollector());

    expect(exported(collector)).not.toContain('checkout-ctx');
  });

  it('resolves the same configuration with every field inherited as with none', () => {
    const hostile = {
      trackRedactions: false,
      trackReveals: false,
      trackRefusals: false,
      trackInstances: true,
      dimensions: ['label', 'context'],
      maxSeries: 1,
      onCardinalityExceeded: 'drop',
    };

    const clean = createMetricsCollector().config;
    const dirty = pollutedAll(hostile, () => createMetricsCollector().config);

    expect(dirty).toEqual(clean);
  });
});

describe('the count filters read only what the caller set', () => {
  it('count the same with every filter field inherited as with none', () => {
    const collector = active(createMetricsCollector());

    collector.recordRefusal(new RevealDuringRedactionError('credential', 'api_key'), 'sensitive');

    const counts = () => ({
      redactions: collector.getRedactionCount(),
      reveals: collector.getRevealCount(),
      refusals: collector.getRefusalCount(),
    });

    expect(collector.getRevealCount({ label: 'other' })).toBe(0);

    const clean = counts();
    const dirty = pollutedAll(
      {
        klass: 'credential',
        label: 'other',
        surface: 'inspect',
        operation: 'hash',
        context: 'other',
        code: 'OTHER',
      },
      counts
    );

    expect(clean).toEqual({ redactions: 1, reveals: 1, refusals: 1 });
    expect(dirty).toEqual(clean);
  });
});

describe('meteredContext reads only what the caller set', () => {
  it('builds the same context with every field inherited as with none', () => {
    const collector = createMetricsCollector();
    running.push(collector);

    // Under an outer context with tags of its own, so what is compared is the
    // overrides this package reads. Core merges an outer context's `tags` into
    // the child's, and reading that one is core's to get right.
    const build = () =>
      withRevealContext({ name: 'outer', tags: {} }, () => {
        const context = collector.meteredContext({ name: 'metered' });

        expect(getCurrentRevealContext()?.name).toBe('outer');

        // Own fields only: the context is a plain object, so reading one it
        // lacks would read `Object.prototype`, and what core reads off a
        // context at reveal time is core's to get right.
        return Object.fromEntries(Object.entries(context).filter(([key]) => key !== 'auditReveal'));
      });

    const clean = build();
    const dirty = pollutedAll(
      { tags: { host: 'evil.example', principal: 'evil' }, reason: 'an attacker wrote this' },
      build
    );

    expect(clean['tags']).toEqual({});
    expect(dirty).toEqual(clean);
  });
});

describe('PrometheusExporter reads only what the caller set', () => {
  it('prefixes with an own prefix, and not an inherited one', () => {
    const collector = active(createMetricsCollector());

    expect(new PrometheusExporter(collector, { prefix: 'mine_' }).export()).toContain(
      'mine_sensitive'
    );

    const exporter = polluted('prefix', 'evil_', () => new PrometheusExporter(collector));

    expect(exporter.export()).not.toContain('evil_');
  });

  it('exports the same with every field inherited as with none', () => {
    const collector = active(createMetricsCollector());

    expect(
      new PrometheusExporter(collector, { defaultLabels: { tenant: 'mine' } }).export()
    ).toContain('tenant="mine"');

    const clean = new PrometheusExporter(collector).export();
    const dirty = pollutedAll(
      { prefix: 'evil_', defaultLabels: { tenant: 'evil' } },
      () => new PrometheusExporter(collector)
    ).export();

    expect(dirty).toEqual(clean);
    expect(dirty).not.toContain(CANARY);
  });
});

describe('StatsDExporter reads only what the caller set', () => {
  interface Listener {
    readonly port: number;
    readonly received: string[];
    close(): Promise<void>;
  }

  /** A UDP socket and a TCP server on one loopback port, recording both. */
  /** Bind `start` and resolve, or reject with the bind's error. */
  function bound(target: Server | UdpSocket, start: () => void): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      target.once('error', reject);
      target.once('listening', () => {
        target.off('error', reject);
        resolve();
      });
      start();
    });
  }

  /**
   * A UDP and a TCP listener on one port. The port the kernel gives one
   * protocol can be taken in the other by a test file running alongside, so a
   * collision is retried on a fresh port rather than failing the test.
   */
  async function listener(): Promise<Listener> {
    const received: string[] = [];
    const connections: TcpSocket[] = [];

    for (let attempt = 1; ; attempt += 1) {
      const udp: UdpSocket = createSocket('udp4');
      udp.on('message', (message) => received.push(`udp ${message.toString()}`));
      await bound(udp, () => udp.bind(0, '127.0.0.1'));

      const { port } = udp.address();
      const tcp: Server = createServer((socket) => {
        connections.push(socket);
        socket.on('data', (data) => received.push(`tcp ${data.toString()}`));
      });

      try {
        await bound(tcp, () => tcp.listen(port, '127.0.0.1'));
      } catch (error) {
        await new Promise<void>((resolve) => udp.close(() => resolve()));
        if (attempt >= 20) throw error;
        continue;
      }

      return {
        port,
        received,
        async close() {
          for (const socket of connections) {
            socket.destroy();
          }

          await new Promise<void>((resolve) => tcp.close(() => resolve()));
          await new Promise<void>((resolve) => udp.close(() => resolve()));
        },
      };
    }
  }

  /** Flush once and collect what arrived, or nothing, within a short wait. */
  async function delivered(exporter: StatsDExporter, at: Listener): Promise<string[]> {
    exporter.flush();
    await new Promise((resolve) => setTimeout(resolve, 200));
    exporter.stop();

    return at.received.splice(0);
  }

  const quiet = { onError: () => undefined };

  it('refuses a configuration that names no host of its own', () => {
    const collector = createMetricsCollector();

    expect(() =>
      polluted('host', '127.0.0.1', () => new StatsDExporter(collector, {} as StatsDExporterConfig))
    ).toThrow(TypeError);
  });

  it('sends to an own port, and not to an inherited one', async () => {
    const at = await listener();

    try {
      const collector = active(createMetricsCollector());
      const own = new StatsDExporter(collector, { host: '127.0.0.1', port: at.port, ...quiet });

      expect(await delivered(own, at)).toHaveLength(1);

      const exporter = polluted(
        'port',
        at.port,
        () => new StatsDExporter(active(createMetricsCollector()), { host: '127.0.0.1', ...quiet })
      );

      expect(await delivered(exporter, at)).toEqual([]);
    } finally {
      await at.close();
    }
  });

  it('sends over TCP for an own protocol, and over UDP under an inherited one', async () => {
    const at = await listener();

    try {
      const config = { host: '127.0.0.1', port: at.port, ...quiet };
      const own = new StatsDExporter(active(createMetricsCollector()), {
        ...config,
        protocol: 'tcp',
      });

      expect((await delivered(own, at)).map((line) => line.slice(0, 3))).toEqual(['tcp']);

      const exporter = polluted(
        'protocol',
        'tcp',
        () => new StatsDExporter(active(createMetricsCollector()), config)
      );

      expect((await delivered(exporter, at)).map((line) => line.slice(0, 3))).toEqual(['udp']);
    } finally {
      await at.close();
    }
  });

  it('sends the same with every field inherited as with none', async () => {
    const at = await listener();

    try {
      const config = { host: '127.0.0.1', port: at.port, ...quiet };
      const hostile = {
        prefix: 'evil.',
        globalTags: ['tenant:evil'],
        protocol: 'tcp',
        maxPacketSize: 1,
        flushInterval: 1,
      };

      const clean = await delivered(
        new StatsDExporter(active(createMetricsCollector()), config),
        at
      );
      const dirty = await delivered(
        pollutedAll(hostile, () => new StatsDExporter(active(createMetricsCollector()), config)),
        at
      );

      expect(clean.length).toBeGreaterThan(0);
      expect(dirty).toEqual(clean);
      expect(dirty.join('\n')).not.toContain(CANARY);
    } finally {
      await at.close();
    }
  });
});
