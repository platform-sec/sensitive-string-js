---
'@platform-sec/sensitive-string-scrub': patch
---

`findCoreImports()` sees an import from a core subpath, and also a default import, a namespace
import, `export *`, a side-effect import, `require()`, `import x = require()` and a dynamic
`import()`, each of which it reports as the name `*` so that no allowlist passes one. An
`export { name } from` core is reported by name.
