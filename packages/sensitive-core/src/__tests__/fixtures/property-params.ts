import type fc from 'fast-check';

/**
 * The fast-check parameters every property suite runs with: a fixed seed, so a
 * failure in CI reproduces locally, and a run count small enough for the
 * normal suite.
 *
 * Two environment variables widen a search without editing a file:
 * `PROPERTY_RUN_SCALE` multiplies every run count (`PROPERTY_RUN_SCALE=50`
 * for a long search), and `PROPERTY_SEED` replaces every seed. A failure
 * prints the seed and path that reproduce it.
 */
export function propertyParams<T>(seed: number, numRuns: number): fc.Parameters<T> {
  const scale = Number(process.env['PROPERTY_RUN_SCALE'] ?? '1');
  const override = process.env['PROPERTY_SEED'];

  return {
    seed: override === undefined ? seed : Number(override),
    numRuns: Math.max(1, Math.round(numRuns * (Number.isFinite(scale) && scale > 0 ? scale : 1))),
  };
}
