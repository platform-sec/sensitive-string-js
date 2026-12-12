---
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-zod': patch
---

The manifest no longer declares a `module` field. It named the CommonJS entry, which a bundler that
reads `module` takes for ESM. `exports`, `main` and `types` describe the package.
