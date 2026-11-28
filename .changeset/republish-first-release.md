---
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-zod': patch
'@platform-sec/sensitive-string-testing': patch
'@platform-sec/eslint-plugin-sensitive-string': patch
---

Republish the first release with its code. The packages published as core 0.6.0 and zod, testing
and the ESLint plugin 0.2.0 contain no `dist`, only their README, licence and manifest, so nothing
in them can be imported. Those versions are deprecated. This release carries the same source, built.

The release workflow signed the right tarballs, but its publish tool repacked each package directory
in a job that never builds, and nothing compared what reached npm with what was signed. Publishing
now uploads the signed tarball itself and fails unless the registry then holds those exact bytes.
