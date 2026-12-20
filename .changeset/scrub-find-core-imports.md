---
'@platform-sec/sensitive-string-scrub': patch
---

`findCoreImports()` sees an import from a core subpath, and also a default import, a namespace
import, `export *`, a side-effect import, `require()`, `import x = require()`, a dynamic `import()`
and `createRequire(f)(...)`, each of which it reports as the name `*` so that no allowlist passes
one. An `export { name } from` core is reported by name. It reads a statement written without
spaces, and a clause with a comment inside its braces. It reports an import from lite as one from
core, since lite's subpaths carry the same names.
