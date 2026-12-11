import { fileURLToPath } from 'node:url';

/**
 * `@platform-sec/sensitive-string-lite` and its subpaths, from source.
 *
 * Core's sources import lite by its package name, and a test that reaches one
 * of lite's internal modules imports it by path. Resolved through the package,
 * the name would load lite's built `dist`, and the test's path its TypeScript:
 * two copies of the class, between which no brand check passes. Both resolve
 * to `src` here. A package that reaches lite through core's `dist` loads lite's
 * `dist` alone, as it always loaded core's.
 */
export const liteFromSource = [
  {
    find: /^@platform-sec\/sensitive-string-lite$/,
    replacement: fileURLToPath(new URL('./packages/sensitive-lite/src/index.ts', import.meta.url)),
  },
  {
    find: /^@platform-sec\/sensitive-string-lite\/(.+)$/,
    replacement: fileURLToPath(
      new URL('./packages/sensitive-lite/src/entry/$1.ts', import.meta.url)
    ),
  },
];
