---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-zod': patch
---

Source maps carry their TypeScript source inline, so a stack trace or a debugger mapped through
them shows the code. They used to name `../src` files the package does not ship.
