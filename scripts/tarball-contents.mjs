/**
 * What a packed tarball holds, for `release:check --require-tarballs`.
 */
import { gunzipSync } from 'node:zlib';

/**
 * Paths a tarball must never carry. `release:pack` packs whatever `dist`
 * holds, and a `dist` left from an older build kept outputs a clean build no
 * longer makes: sensitive-nestjs once shipped `dist/__tests__/fixtures.js`,
 * canary included, from a build before its tsconfig excluded the directory.
 * CI packs from a fresh checkout, so this guards a local pack and a tsconfig
 * that stops excluding tests.
 */
const FORBIDDEN_TARBALL_PATH =
  /(^|\/)(__tests__|__benchmarks__|__fixtures__|fixtures)(\/|$)|\.(test|spec|bench)\.[cm]?[jt]sx?(\.map)?$|(^|\/)\.env(\.|$)/;

/** The file paths in a gzipped tar, read from its ustar headers. */
export function tarballEntries(gzipped) {
  const tar = gunzipSync(gzipped);
  const names = [];
  let offset = 0;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;

    const field = (start, length) =>
      header
        .subarray(start, start + length)
        .toString('utf8')
        .replace(/\0.*$/s, '');
    const name = field(0, 100);
    const prefix = field(345, 155);
    const size = Number.parseInt(field(124, 12).trim() || '0', 8);
    const type = field(156, 1);

    if (type === '' || type === '0') names.push(prefix === '' ? name : `${prefix}/${name}`);
    offset += 512 + Math.ceil(size / 512) * 512;
  }

  return names;
}

/** Tarball paths that are tests, benchmarks, fixtures or environment files. */
export function forbiddenTarballPaths(entries) {
  return entries.filter((entry) => FORBIDDEN_TARBALL_PATH.test(entry.replace(/^package\//, '')));
}
